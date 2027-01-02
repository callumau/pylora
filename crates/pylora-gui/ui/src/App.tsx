import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Loader2, RefreshCw, TriangleAlert, X } from 'lucide-react'
import { api, hasGitRemote, isVaultMutation, subscribeUnlocking } from '@/lib/api'
import type {
  AppSnapshot,
  BulkSshProbeScope,
  ConnectionDto,
  ExternalUpdateStatusDto,
  InstallInfoDto,
  NoticeDto,
  PackageManagerUpgradeDto,
  SettingsDto,
  ThemePaletteDto,
  ToneId,
  UpdateCheckDto,
} from '@/lib/types'
import { cn, contrastForeground, contrastRatio, ensureContrast, isLightColor, luminance } from '@/lib/utils'
import { I18nProvider } from '@/i18n'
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
import type { ConnectionEditorState } from '@/components/ConnectionModal'
import ToastStack, { type ToastItem, type ToastTone } from '@/components/ToastStack'

// Lazy-load secondary panes, xterm-based AI Terminal, and modals so startup
// only parses the core catalog shell and keeps xterm out of memory until opened.
const CommandPalette = lazy(() => import('@/components/CommandPalette'))
const ConnectionModal = lazy(() => import('@/components/ConnectionModal'))
const QuickConnectModal = lazy(() => import('@/components/QuickConnectModal'))
const VaultModals = lazy(() => import('@/components/VaultModals'))
const ConfirmDialog = lazy(() =>
  import('@/components/VaultModals').then(module => ({ default: module.ConfirmDialog })),
)
const IdentitiesModal = lazy(() => import('@/components/IdentitiesModal'))
const BulkSshProbeModal = lazy(() => import('@/components/BulkSshProbeModal'))
const SettingsView = lazy(() => import('@/components/SettingsView'))
const SerialPortsView = lazy(() => import('@/components/SerialPortsView'))
const ContainersView = lazy(() => import('@/components/ContainersView'))
const UtilitiesView = lazy(() => import('@/components/UtilitiesView'))
const TerminalView = lazy(() => import('@/components/TerminalView'))
const TourModal = lazy(() => import('@/components/TourModal'))
const UpdateModal = lazy(() => import('@/components/UpdateModal'))

const DEFAULT_NAV_WIDTH = 260
const MIN_NAV_WIDTH = 200
const MAX_NAV_WIDTH = 420
const NAV_WIDTH_STORAGE_KEY = 'pylora.pane.navWidth'
const DEFAULT_INSPECTOR_WIDTH = 360
const MIN_INSPECTOR_WIDTH = 280
const MAX_INSPECTOR_WIDTH = 540
const INSPECTOR_WIDTH_STORAGE_KEY = 'pylora.pane.inspectorWidth'

function clampPaneWidth(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value))
}

function loadPaneWidth(key: string, fallback: number, min: number, max: number): number {
  try {
    const raw = window.localStorage.getItem(key)
    if (raw === null) return fallback
    const parsed = Number.parseInt(raw, 10)
    return Number.isFinite(parsed) ? clampPaneWidth(parsed, min, max) : fallback
  } catch {
    return fallback
  }
}

function PaneLoadingFallback() {
  return (
    <div className="flex flex-1 items-center justify-center bg-[var(--bg-canvas)] text-[12px] text-[var(--text-muted)]">
      <Loader2 size={15} className="mr-2 animate-spin text-[var(--accent)]" />
      Loading…
    </div>
  )
}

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

function Splitter({
  onDrag,
  label,
  onDoubleClick,
}: {
  onDrag: (deltaX: number) => void
  label: string
  onDoubleClick?: () => void
}) {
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
      onDoubleClick={() => onDoubleClick?.()}
      title="Drag to resize · Double-click to reset"
      className="group relative z-20 -mx-[2px] w-[4px] shrink-0 cursor-col-resize touch-none select-none"
    >
      <span
        className={cn(
          'absolute inset-y-0 left-1/2 w-px -translate-x-1/2 transition-colors',
          dragging
            ? 'bg-[var(--accent)]'
            : 'bg-transparent group-hover:bg-[var(--accent)]',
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
  const [navWidth, setNavWidth] = useState(() =>
    loadPaneWidth(NAV_WIDTH_STORAGE_KEY, DEFAULT_NAV_WIDTH, MIN_NAV_WIDTH, MAX_NAV_WIDTH),
  )
  const [inspectorWidth, setInspectorWidth] = useState(() =>
    loadPaneWidth(
      INSPECTOR_WIDTH_STORAGE_KEY,
      DEFAULT_INSPECTOR_WIDTH,
      MIN_INSPECTOR_WIDTH,
      MAX_INSPECTOR_WIDTH,
    ),
  )
  const [unlockingVault, setUnlockingVault] = useState(false)

  useEffect(() => subscribeUnlocking(setUnlockingVault), [])
  const [viewportWidth, setViewportWidth] = useState(() =>
    typeof window === 'undefined' ? 1400 : window.innerWidth,
  )
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [quickConnectOpen, setQuickConnectOpen] = useState(false)
  const [identitiesOpen, setIdentitiesOpen] = useState(false)
  const [connectionEditor, setConnectionEditor] = useState<ConnectionEditorState | null>(null)
  const [vaultModal, setVaultModal] = useState<VaultModalKind | null>(null)
  const [bulkSshProbeScope, setBulkSshProbeScope] = useState<BulkSshProbeScope | null>(null)
  const [confirmState, setConfirmState] = useState<ConfirmOptions | null>(null)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [settingsSection, setSettingsSection] = useState<SettingsSectionId>('appearance')
  const [updateState, setUpdateState] = useState<UpdateCheckDto | null>(null)
  const [checkingUpdates, setCheckingUpdates] = useState(false)
  const [updateModalOpen, setUpdateModalOpen] = useState(false)
  const [installInfo, setInstallInfo] = useState<InstallInfoDto | null>(null)
  const [externalUpdate, setExternalUpdate] = useState<ExternalUpdateStatusDto | null>(null)
  const [externalUpdateDismissed, setExternalUpdateDismissed] = useState(false)
  const [upgradingPackageManager, setUpgradingPackageManager] = useState(false)
  const [packageManagerUpgradeResult, setPackageManagerUpgradeResult] =
    useState<PackageManagerUpgradeDto | null>(null)
  const [mainPane, setMainPane] = useState<
    'connections' | 'terminal' | 'serial-ports' | 'utilities' | 'containers'
  >('connections')
  const [hasOpenedTerminal, setHasOpenedTerminal] = useState(false)
  const [pendingTerminalOpen, setPendingTerminalOpen] = useState<
    | { id: number; kind: 'focus-or-local' }
    | { id: number; kind: 'local' }
    | { id: number; kind: 'ssh'; connectionId: string }
    | null
  >(null)
  const terminalOpenSeqRef = useRef(0)
  const [utilitiesTarget, setUtilitiesTarget] = useState<string | undefined>(undefined)
  const [inspectorTab, setInspectorTab] = useState<InspectorTabId>('details')
  const [focusSearchSignal, setFocusSearchSignal] = useState(0)
  const [toasts, setToasts] = useState<ToastItem[]>([])
  const toastTimersRef = useRef(new Map<string, number>())
  const toastSeqRef = useRef(0)
  const toastsRef = useRef<ToastItem[]>([])
  const noticeTimer = useRef<number | null>(null)
  const snapshotRef = useRef<AppSnapshot | null>(null)
  const lastActivityRef = useRef(Date.now())
  const autoLockFiredRef = useRef(false)
  const lockedByTimeoutVaultIdRef = useRef<string | null>(null)
  const autoUpdateCheckedRef = useRef(false)
  const lastExternalUpdateFocusCheckRef = useRef(0)
  const lastPaletteKeyRef = useRef<string | null>(null)
  /** Bumped by every action so a late background sync cannot overwrite it. */
  const runSeq = useRef(0)

  snapshotRef.current = snapshot
  toastsRef.current = toasts

  /**
   * Applies a snapshot only if no newer action started since `sequence` was
   * captured, preventing out-of-order async responses from overwriting state.
   */
  const applySnapshot = useCallback((next: AppSnapshot, sequence: number) => {
    if (runSeq.current !== sequence) return
    setSnapshot(next)
  }, [])

  useEffect(() => {
    const onResize = () => setViewportWidth(window.innerWidth)
    window.addEventListener('resize', onResize)
    return () => window.removeEventListener('resize', onResize)
  }, [])

  useEffect(() => {
    try {
      window.localStorage.setItem(NAV_WIDTH_STORAGE_KEY, String(navWidth))
    } catch {
      // Pane persistence is best-effort; a full/blocked storage must not break the shell.
    }
  }, [navWidth])

  useEffect(() => {
    try {
      window.localStorage.setItem(INSPECTOR_WIDTH_STORAGE_KEY, String(inspectorWidth))
    } catch {
      // Pane persistence is best-effort; a full/blocked storage must not break the shell.
    }
  }, [inspectorWidth])

  useEffect(() => {
    let cancelled = false
    const sequence = runSeq.current
    api
      .getSnapshot()
      .then(next => {
        if (cancelled) return
        applySnapshot(next, sequence)
        // Probe the secret backends in the background: an absent or locked
        // provider must never block the first render or raise an error toast.
        const probeSequence = runSeq.current
        api
          .probeProviders()
          .then(probed => {
            if (cancelled) return
            if (runSeq.current === probeSequence) {
              setSnapshot(probed)
            } else {
              setSnapshot(current =>
                current ? { ...current, providers: probed.providers } : probed,
              )
            }
          })
          .catch(() => undefined)
      })
      .catch((error: unknown) => {
        if (!cancelled) setLoadError(error instanceof Error ? error.message : String(error))
      })
    return () => {
      cancelled = true
    }
  }, [applySnapshot])

  useEffect(() => {
    if (!snapshot) return
    const key = JSON.stringify([
      snapshot.settings.activePalette,
      snapshot.settings.customText,
      snapshot.settings.fontSize,
      snapshot.settings.fontFamily,
    ])
    if (lastPaletteKeyRef.current === key) return
    lastPaletteKeyRef.current = key
    applyThemePalette(snapshot.settings)
  }, [snapshot])

  useEffect(() => {
    return () => {
      if (noticeTimer.current !== null) window.clearTimeout(noticeTimer.current)
      for (const timer of toastTimersRef.current.values()) window.clearTimeout(timer)
      toastTimersRef.current.clear()
    }
  }, [])

  const dismissToast = useCallback((id: string) => {
    const timer = toastTimersRef.current.get(id)
    if (timer !== undefined) {
      window.clearTimeout(timer)
      toastTimersRef.current.delete(id)
    }
    setToasts(current => current.filter(toast => toast.id !== id))
  }, [])

  const scheduleToastDismiss = useCallback(
    (id: string, tone: ToastTone, loading?: boolean) => {
      const existing = toastTimersRef.current.get(id)
      if (existing !== undefined) window.clearTimeout(existing)
      const delay = loading
        ? 30000
        : tone === 'warning'
          ? 5000
          : tone === 'error'
            ? 6500
            : 3800
      const timer = window.setTimeout(() => dismissToast(id), delay)
      toastTimersRef.current.set(id, timer)
    },
    [dismissToast],
  )

  const pushToast = useCallback(
    (
      message: string,
      tone: ToastTone = 'info',
      loading?: boolean,
      details?: string,
      recordNotification = true,
    ): string => {
      const id = `toast-${++toastSeqRef.current}`
      const toast: ToastItem = {
        id,
        tone,
        message,
        ...(loading ? { loading } : {}),
        ...(details !== undefined ? { details } : {}),
      }
      // Newest on top, at most four visible.
      setToasts(current => [toast, ...current].slice(0, 4))
      scheduleToastDismiss(id, tone, loading)
      if (!loading && recordNotification) {
        const sequence = runSeq.current
        void api
          .recordNotification(tone, message, details)
          .then(next => applySnapshot(next, sequence))
          .catch(() => undefined)
      }
      return id
    },
    [applySnapshot, scheduleToastDismiss],
  )

  const updateToast = useCallback(
    (id: string, patch: Partial<Omit<ToastItem, 'id'>>) => {
      const existing = toastsRef.current.find(toast => toast.id === id)
      setToasts(current =>
        current.map(toast => (toast.id === id ? { ...toast, ...patch } : toast)),
      )
      const tone = patch.tone ?? existing?.tone ?? 'info'
      scheduleToastDismiss(id, tone, patch.loading ?? existing?.loading)
      if (patch.loading === false && existing) {
        const sequence = runSeq.current
        void api
          .recordNotification(
            tone,
            patch.message ?? existing.message,
            patch.details ?? existing.details,
          )
          .then(next => applySnapshot(next, sequence))
          .catch(() => undefined)
      }
    },
    [applySnapshot, scheduleToastDismiss],
  )

  const toggleToastExpand = useCallback(
    (id: string, expanded: boolean) => {
      if (expanded) {
        const timer = toastTimersRef.current.get(id)
        if (timer !== undefined) {
          window.clearTimeout(timer)
          toastTimersRef.current.delete(id)
        }
        return
      }
      const toast = toastsRef.current.find(item => item.id === id)
      if (toast) scheduleToastDismiss(id, toast.tone, toast.loading)
    },
    [scheduleToastDismiss],
  )

  const notify = useCallback(
    (message: string, tone: ToneId = 'idle', details?: string) => {
      setLocalNotice({
        message,
        tone,
        ...(details !== undefined ? { details } : {}),
      })
      if (noticeTimer.current !== null) window.clearTimeout(noticeTimer.current)
      noticeTimer.current = window.setTimeout(() => setLocalNotice(null), 6000)
      const toastTone: ToastTone =
        tone === 'success'
          ? 'success'
          : tone === 'warning'
            ? 'warning'
            : tone === 'error'
              ? 'error'
              : 'info'
      pushToast(message, toastTone, undefined, details)
    },
    [pushToast],
  )

  const checkForUpdates = useCallback(
    async (opts?: { silent?: boolean }): Promise<UpdateCheckDto | null> => {
      setCheckingUpdates(true)
      try {
        const result = await api.checkForUpdates()
        setUpdateState(result)
        setInstallInfo(result.installInfo)
        return result
      } catch (cause) {
        const message = cause instanceof Error ? cause.message : String(cause)
        const currentVersion = snapshotRef.current?.settings.appVersion ?? ''
        const failed: UpdateCheckDto = {
          status: 'error',
          currentVersion,
          installMode: 'in-app',
          message,
          available: null,
          installInfo: installInfo ?? {
            installMode: 'in-app',
            source: 'unknown',
            label: 'Unknown',
            packageName: null,
            upgradeCommand: null,
            canRunUpgrade: false,
            upgradeNote: null,
          },
        }
        setUpdateState(current => ({
          ...failed,
          installMode: current?.installMode ?? failed.installMode,
          installInfo: current?.installInfo ?? installInfo ?? failed.installInfo,
        }))
        if (!opts?.silent) notify(message, 'error')
        return failed
      } finally {
        setCheckingUpdates(false)
      }
    },
    [notify, installInfo],
  )

  // One silent signed-release check per app launch, never installing on its own.
  useEffect(() => {
    if (!snapshot) return
    if (autoUpdateCheckedRef.current) return
    autoUpdateCheckedRef.current = true
    if (!snapshot.settings.autoCheckUpdates) return
    void checkForUpdates({ silent: true }).then(result => {
      if (!result) return
      if (result.status === 'error') {
        if (!snapshot.settings.notifyUpdateFailures) return
        const key = 'pylora.lastUpdateFailureNoticeAt'
        const now = Date.now()
        let last = 0
        try {
          const raw = window.localStorage.getItem(key)
          if (raw !== null) last = Number.parseInt(raw, 10) || 0
        } catch {
          last = 0
        }
        if (last > 0 && now - last < 86_400_000) return
        try {
          window.localStorage.setItem(key, String(now))
        } catch {
          // Storage may be unavailable; still surface the failure once.
        }
        const sequence = runSeq.current
        void api
          .recordNotification('warning', 'Update check failed', result.message)
          .then(next => applySnapshot(next, sequence))
          .catch(() => undefined)
        return
      }
      if (result.status !== 'available' || !result.available) return
      if (result.available.skipped || result.available.coolingDown) return
      const available = result.available
      const count = available.changelog.length
      const message = `Update v${available.version.replace(/^v/, '')} available`
      const details = `${count} changelog ${count === 1 ? 'entry' : 'entries'} · signer ${available.signerId}`
      const sequence = runSeq.current
      void api
        .recordNotification('info', message, details)
        .then(next => applySnapshot(next, sequence))
        .catch(() => undefined)
      pushToast(message, 'info', undefined, details, false)
    })
  }, [snapshot, checkForUpdates, applySnapshot, pushToast])

  const hasSnapshot = snapshot !== null

  useEffect(() => {
    if (!hasSnapshot) return
    let cancelled = false
    api
      .getInstallInfo()
      .then(info => {
        if (!cancelled) setInstallInfo(info)
      })
      .catch(() => undefined)
    return () => {
      cancelled = true
    }
  }, [hasSnapshot])

  const externalUpdateOnDisk = externalUpdate?.updatedOnDisk ?? false
  useEffect(() => {
    if (!hasSnapshot || externalUpdateOnDisk) return
    let cancelled = false
    const apply = (result: ExternalUpdateStatusDto) => {
      if (cancelled) return
      setExternalUpdate(current =>
        result.updatedOnDisk || !current ? result : current,
      )
    }
    const check = () => {
      api
        .checkExternalUpdate()
        .then(apply)
        .catch(() => undefined)
    }
    void check()
    const timer = window.setInterval(() => {
      if (!document.hidden) void check()
    }, 30_000)
    const onFocus = () => {
      if (document.hidden) return
      const now = Date.now()
      if (now - lastExternalUpdateFocusCheckRef.current < 5_000) return
      lastExternalUpdateFocusCheckRef.current = now
      void check()
    }
    window.addEventListener('focus', onFocus)
    document.addEventListener('visibilitychange', onFocus)
    return () => {
      cancelled = true
      window.clearInterval(timer)
      window.removeEventListener('focus', onFocus)
      document.removeEventListener('visibilitychange', onFocus)
    }
  }, [hasSnapshot, externalUpdateOnDisk])

  const runPackageManagerUpgrade =
    useCallback(async (): Promise<PackageManagerUpgradeDto | null> => {
      setUpgradingPackageManager(true)
      try {
        const result = await api.runPackageManagerUpgrade()
        setPackageManagerUpgradeResult(result)
        notify(result.message, result.success ? 'success' : 'error')
        if (result.success) {
          try {
            const status = await api.checkExternalUpdate()
            setExternalUpdate(status)
          } catch {
            // External update detection is best-effort after an upgrade.
          }
        }
        return result
      } catch (cause) {
        const message = cause instanceof Error ? cause.message : String(cause)
        const failed: PackageManagerUpgradeDto = {
          success: false,
          packageManager: installInfo?.label ?? 'package manager',
          command: installInfo?.upgradeCommand ?? '',
          exitCode: null,
          stdout: '',
          stderr: '',
          message,
        }
        setPackageManagerUpgradeResult(failed)
        notify(message, 'error')
        return failed
      } finally {
        setUpgradingPackageManager(false)
      }
    }, [installInfo, notify])

  const restartApp = useCallback(async (): Promise<void> => {
    try {
      await api.restartApp()
    } catch (cause) {
      notify(cause instanceof Error ? cause.message : String(cause), 'error')
    }
  }, [notify])

  const run = useCallback(
    async (
      promise: Promise<AppSnapshot>,
      options?: { silent?: boolean },
    ): Promise<AppSnapshot | null> => {
      const mutatesVault = isVaultMutation(promise)
      const sequence = ++runSeq.current
      setPending(count => count + 1)
      try {
        const next = await promise
        if (runSeq.current !== sequence) return null
        applySnapshot(next, sequence)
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
        if (mutatesVault && next.activeVault.gitSyncMode === 'instant' && hasGitRemote(next)) {
          void api
            .gitSyncNow()
            .then(synced => applySnapshot(synced, sequence))
            .catch(() => undefined)
        }
        return next
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        if (!options?.silent) notify(message, 'error')
        return null
      } finally {
        setPending(count => Math.max(0, count - 1))
      }
    },
    [applySnapshot, notify],
  )

  const handleSkipUpdate = useCallback(
    async (version: string | null) => {
      const next = await run(api.skipUpdateVersion(version))
      if (!next) return
      setUpdateState(current => {
        if (!current?.available) return current
        const skipped = next.settings.skippedUpdateVersion
        return {
          ...current,
          available: {
            ...current.available,
            skipped:
              skipped !== null &&
              skipped.replace(/^v/, '') === current.available.version.replace(/^v/, ''),
          },
        }
      })
    },
    [run],
  )

  // Periodic background pull: refreshes the catalog when a teammate pushed, and
  // stays silent when the host is offline.
  const autoPullMins = snapshot?.activeVault.gitAutoPullMins ?? 0
  const canAutoPull = snapshot !== null && hasGitRemote(snapshot)
  useEffect(() => {
    if (autoPullMins <= 0 || !canAutoPull) return
    const timer = window.setInterval(() => {
      if (document.hidden) return
      const sequence = runSeq.current
      void api
        .gitPull()
        .then(next => applySnapshot(next, sequence))
        .catch(() => undefined)
    }, autoPullMins * 60_000)
    return () => window.clearInterval(timer)
  }, [applySnapshot, autoPullMins, canAutoPull])

  // Auto-lock: while an encrypted vault is unlocked, schedule a single
  // deadline timer instead of a 1-second root state tick so the app stays
  // completely idle between user interactions.
  const activeVaultId = snapshot?.activeVault.root ?? null
  const activeVaultName = snapshot?.activeVault.name ?? ''
  const activeVaultLocked = snapshot?.activeVault.locked ?? false
  const activeVaultHasKeychain = snapshot?.activeVault.hasKeychainPassphrase ?? false
  const autoLockMins = snapshot?.settings.autoLockMins ?? 0
  const autoLockEnabled =
    snapshot !== null &&
    snapshot.activeVault.encrypted &&
    !snapshot.activeVault.locked &&
    snapshot.settings.autoLockMins > 0
  useEffect(() => {
    if (!autoLockEnabled) {
      return
    }
    lastActivityRef.current = Date.now()
    autoLockFiredRef.current = false
    let deadlineTimer: number | null = null

    const clearTimer = () => {
      if (deadlineTimer !== null) {
        window.clearTimeout(deadlineTimer)
        deadlineTimer = null
      }
    }

    const checkDeadline = () => {
      clearTimer()
      const remainingMs = lastActivityRef.current + autoLockMins * 60_000 - Date.now()
      if (remainingMs <= 0) {
        if (!autoLockFiredRef.current) {
          autoLockFiredRef.current = true
          lockedByTimeoutVaultIdRef.current = activeVaultId
          void run(api.lockVault())
        }
        return
      }
      // Cap individual setTimeout delay to 60s so system suspend/resume wakes
      // still catch an elapsed deadline promptly.
      deadlineTimer = window.setTimeout(checkDeadline, Math.min(remainingMs, 60_000))
    }

    const markActivity = () => {
      const now = Date.now()
      // Throttle timer rescheduling on high-frequency mousemove/wheel events.
      const prev = lastActivityRef.current
      lastActivityRef.current = now
      if (now - prev >= 1000) {
        checkDeadline()
      }
    }

    const activityEvents: Array<[string, AddEventListenerOptions?]> = [
      ['mousemove', { passive: true }],
      ['keydown', undefined],
      ['mousedown', undefined],
      ['wheel', { passive: true }],
      ['focus', undefined],
    ]
    for (const [eventName, options] of activityEvents) {
      window.addEventListener(eventName, markActivity, options)
    }
    document.addEventListener('visibilitychange', checkDeadline)
    checkDeadline()
    return () => {
      clearTimer()
      document.removeEventListener('visibilitychange', checkDeadline)
      for (const [eventName, options] of activityEvents) {
        window.removeEventListener(eventName, markActivity, options)
      }
    }
  }, [autoLockEnabled, autoLockMins, activeVaultId, run])

  // Auto-unlock on user interaction when a vault was locked by inactivity
  // timeout and has its passphrase saved in the OS keychain.
  useEffect(() => {
    if (!activeVaultLocked || lockedByTimeoutVaultIdRef.current !== activeVaultId) {
      if (!activeVaultLocked) lockedByTimeoutVaultIdRef.current = null
      return
    }
    if (!activeVaultHasKeychain) return

    let triggered = false
    const onInteract = () => {
      if (triggered) return
      triggered = true
      lockedByTimeoutVaultIdRef.current = null
      void (async () => {
        const result = await run(api.unlockVaultFromKeychain())
        if (!result || result.activeVault.locked) {
          setVaultModal('unlock')
        }
      })()
    }

    const events: Array<[string, AddEventListenerOptions?]> = [
      ['pointerdown', { passive: true }],
      ['mousedown', { passive: true }],
      ['keydown', undefined],
    ]
    for (const [eventName, options] of events) {
      window.addEventListener(eventName, onInteract, options)
    }
    return () => {
      for (const [eventName, options] of events) {
        window.removeEventListener(eventName, onInteract, options)
      }
    }
  }, [activeVaultId, activeVaultName, activeVaultLocked, activeVaultHasKeychain, run])

  /**
   * Runs an action and keeps the exact failure message.
   *
   * `run` resolves a rejection to `null` after showing the status toast, so the
   * same promise is observed here as well: dialogs need the precise backend
   * text inline, next to the field that caused it.
   */
  const runCaptured = useCallback(
    async (
      promise: Promise<AppSnapshot>,
      options?: { silent?: boolean },
    ): Promise<RunOutcome> => {
      const settled = promise.then(
        () => null,
        (cause: unknown) => (cause instanceof Error ? cause.message : String(cause)),
      )
      const next = await run(promise, options)
      const rejection = await settled
      const noticeError = next && next.notice.tone === 'error' ? next.notice.message : null
      return { snapshot: next, error: rejection ?? noticeError }
    },
    [run],
  )

  const launchConnection = useCallback(
    async (
      id: string,
      forceNew = false,
      runtimeOverrides?: Record<string, string>,
    ): Promise<AppSnapshot | null> => {
      const name = snapshotRef.current?.connections.find(c => c.id === id)?.name ?? 'connection'
      const toastId = pushToast(`Launching ${name}…`, 'info', true)
      const outcome = await runCaptured(
        api.launchConnection(id, forceNew, runtimeOverrides),
        { silent: true },
      )
      if (outcome.error !== null) {
        updateToast(toastId, {
          tone: 'error',
          message: outcome.error,
          loading: false,
          details: outcome.snapshot?.notice.details,
        })
      } else if (outcome.snapshot) {
        const noticeTone = outcome.snapshot.notice.tone
        if (noticeTone === 'error') {
          updateToast(toastId, {
            tone: 'error',
            message: outcome.snapshot.notice.message,
            loading: false,
            details: outcome.snapshot.notice.details,
          })
        } else if (noticeTone === 'warning') {
          updateToast(toastId, {
            tone: 'warning',
            message: outcome.snapshot.notice.message,
            loading: false,
            details: outcome.snapshot.notice.details,
          })
        } else {
          updateToast(toastId, {
            tone: 'success',
            message: outcome.snapshot.notice.message,
            loading: false,
            details: outcome.snapshot.notice.details,
          })
        }
      }
      return outcome.snapshot
    },
    [pushToast, runCaptured, updateToast],
  )

  const launchDiscovered = useCallback(
    async (index: number): Promise<AppSnapshot | null> => {
      const name =
        snapshotRef.current?.discovered.find(d => d.index === index)?.name ?? 'host'
      const toastId = pushToast(`Launching ${name}…`, 'info', true)
      const outcome = await runCaptured(api.launchDiscovered(index), { silent: true })
      if (outcome.error !== null) {
        updateToast(toastId, {
          tone: 'error',
          message: outcome.error,
          loading: false,
          details: outcome.snapshot?.notice.details,
        })
      } else if (outcome.snapshot) {
        const noticeTone = outcome.snapshot.notice.tone
        if (noticeTone === 'error') {
          updateToast(toastId, {
            tone: 'error',
            message: outcome.snapshot.notice.message,
            loading: false,
            details: outcome.snapshot.notice.details,
          })
        } else if (noticeTone === 'warning') {
          updateToast(toastId, {
            tone: 'warning',
            message: outcome.snapshot.notice.message,
            loading: false,
            details: outcome.snapshot.notice.details,
          })
        } else {
          updateToast(toastId, {
            tone: 'success',
            message: outcome.snapshot.notice.message,
            loading: false,
            details: outcome.snapshot.notice.details,
          })
        }
      }
      return outcome.snapshot
    },
    [pushToast, runCaptured, updateToast],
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

  const overlayOpen =
    paletteOpen ||
    quickConnectOpen ||
    identitiesOpen ||
    connectionEditor !== null ||
    vaultModal !== null ||
    confirmState !== null ||
    bulkSshProbeScope !== null ||
    updateModalOpen ||
    Boolean(snapshot?.tour.open)

  const modalOpen = overlayOpen || settingsOpen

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
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'r') {
        event.preventDefault()
        void run(api.refreshDiscovered())
        return
      }
      if (event.key === 'Escape' && !overlayOpen && !inField) {
        if (
          typeof document !== 'undefined' &&
          document.querySelector('[role="menu"], [role="listbox"]')
        ) {
          return
        }
        if (settingsOpen) {
          event.preventDefault()
          setSettingsOpen(false)
          return
        }
        if (mainPane !== 'connections') {
          event.preventDefault()
          setMainPane('connections')
          return
        }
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
            void launchDiscovered(current.selection.discoveredIndex)
          }
          return
        }
        const selected = current.connections.find(
          connection => connection.id === current.selection.connectionId,
        )
        if (selected) {
          event.preventDefault()
          void launchConnection(selected.id)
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
  }, [launchConnection, launchDiscovered, mainPane, modalOpen, overlayOpen, run, settingsOpen])

  const openPalette = useCallback(() => setPaletteOpen(true), [])
  const openQuickConnect = useCallback(() => setQuickConnectOpen(true), [])
  const openIdentities = useCallback(() => setIdentitiesOpen(true), [])
  const openLocalTerminal = useCallback(() => {
    setSettingsOpen(false)
    setHasOpenedTerminal(true)
    terminalOpenSeqRef.current += 1
    setPendingTerminalOpen({ id: terminalOpenSeqRef.current, kind: 'focus-or-local' })
    setMainPane('terminal')
  }, [])
  const openAiSshTerminal = useCallback((connectionId: string) => {
    setSettingsOpen(false)
    setHasOpenedTerminal(true)
    terminalOpenSeqRef.current += 1
    setPendingTerminalOpen({ id: terminalOpenSeqRef.current, kind: 'ssh', connectionId })
    setMainPane('terminal')
  }, [])
  const openSerialPorts = useCallback(() => {
    setSettingsOpen(false)
    setMainPane('serial-ports')
  }, [])
  const openUtilities = useCallback((target?: string) => {
    setSettingsOpen(false)
    setUtilitiesTarget(target)
    setMainPane('utilities')
  }, [])
  const openContainers = useCallback(() => {
    setSettingsOpen(false)
    setMainPane('containers')
  }, [])
  const showConnectionCatalog = useCallback(() => {
    setSettingsOpen(false)
    setMainPane('connections')
  }, [])
  const openVaultModal = useCallback((kind: VaultModalKind) => setVaultModal(kind), [])
  const openBulkSshProbe = useCallback((scope: BulkSshProbeScope) => setBulkSshProbeScope(scope), [])
  const openTour = useCallback(() => {
    void run(api.tourAction('open'))
  }, [run])
  const confirm = useCallback((options: ConfirmOptions) => setConfirmState(options), [])
  const openInspectorTab = useCallback((tab: InspectorTabId) => {
    setSettingsOpen(false)
    setMainPane('connections')
    setInspectorTab(tab)
  }, [])
  const openUpdateModal = useCallback(() => setUpdateModalOpen(true), [])

  const workspace = useMemo<WorkspaceValue | null>(() => {
    if (!snapshot) return null
    return {
      snapshot,
      busy: pending > 0,
      run,
      runCaptured,
      launchConnection,
      launchDiscovered,
      notify,
      openPalette,
      openQuickConnect,
      openConnectionEditor,
      openIdentities,
      openSettings,
      mainPane,
      openLocalTerminal,
      openAiSshTerminal,
      openSerialPorts,
      openUtilities,
      openContainers,
      showConnectionCatalog,
      openVaultModal,
      openBulkSshProbe,
      openTour,
      confirm,
      inspectorTab,
      openInspectorTab,
      updateState,
      checkingUpdates,
      checkForUpdates,
      openUpdateModal,
      installInfo,
      externalUpdate,
      externalUpdateDismissed,
      upgradingPackageManager,
      packageManagerUpgradeResult,
      runPackageManagerUpgrade,
      restartApp,
    }
  }, [
    snapshot,
    pending,
    run,
    runCaptured,
    launchConnection,
    launchDiscovered,
    notify,
    openPalette,
    openQuickConnect,
    openConnectionEditor,
    openIdentities,
    openSettings,
    mainPane,
    openLocalTerminal,
    openAiSshTerminal,
    openSerialPorts,
    openUtilities,
    openContainers,
    showConnectionCatalog,
    openVaultModal,
    openBulkSshProbe,
    openTour,
    confirm,
    inspectorTab,
    openInspectorTab,
    updateState,
    checkingUpdates,
    checkForUpdates,
    openUpdateModal,
    installInfo,
    externalUpdate,
    externalUpdateDismissed,
    upgradingPackageManager,
    packageManagerUpgradeResult,
    runPackageManagerUpgrade,
    restartApp,
  ])

  const locale = snapshot?.settings.locale ?? 'en'

  if (loadError) {
    return (
      <I18nProvider locale={locale}>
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
      </I18nProvider>
    )
  }

  if (!snapshot || !workspace) {
    return (
      <I18nProvider locale={locale}>
      <div className="flex h-full items-center justify-center gap-3 bg-[var(--bg-canvas)] text-[var(--text-muted)]">
        <Loader2 size={18} className="animate-spin text-[var(--accent)]" />
        <span className="text-[13px]">Loading vault catalogue…</span>
      </div>
      </I18nProvider>
    )
  }

  const notice: NoticeDto = localNotice ?? snapshot.notice
  const effectiveNavWidth = Math.min(
    navWidth,
    Math.max(MIN_NAV_WIDTH, viewportWidth - MIN_INSPECTOR_WIDTH - 460),
  )
  const effectiveInspector = Math.min(
    inspectorWidth,
    Math.max(MIN_INSPECTOR_WIDTH, viewportWidth - effectiveNavWidth - 460),
  )

  return (
    <I18nProvider locale={snapshot?.settings?.locale ?? 'en'}>
    <TooltipProvider>
      <WorkspaceContext.Provider value={workspace}>
        <div className="flex h-full min-h-0 flex-col overflow-hidden bg-[var(--bg-canvas)] text-[var(--text-primary)]">
          <Header autoLockLastActivityRef={lastActivityRef} />
          {externalUpdate?.updatedOnDisk && !externalUpdateDismissed ? (
            <div className="flex shrink-0 items-center justify-between gap-3 border-b border-[var(--green-border)] bg-[var(--green-tint)] px-4 py-2 text-[12px]">
              <div className="flex min-w-0 items-center gap-2 text-[var(--tone-green-fg)]">
                <RefreshCw size={14} className="shrink-0" />
                <span className="truncate">
                  {externalUpdate.detectedVersion
                    ? `Pylora v${externalUpdate.detectedVersion.replace(/^v/, '')} has been installed — restart to apply.`
                    : 'New version installed — restart to apply.'}
                </span>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <Button variant="primary" size="xs" onClick={() => void restartApp()}>
                  Restart Now
                </Button>
                <button
                  type="button"
                  aria-label="Dismiss restart banner"
                  onClick={() => setExternalUpdateDismissed(true)}
                  className="focus-ring inline-flex h-7 w-7 items-center justify-center rounded-md text-[var(--tone-green-fg)] transition-colors hover:bg-[var(--green-border)]"
                >
                  <X size={14} />
                </button>
              </div>
            </div>
          ) : null}
          <div className="flex min-h-0 flex-1">
            <Navigator width={effectiveNavWidth} focusSignal={focusSearchSignal} />
            <Splitter
              label="Resize navigator"
              onDrag={delta => {
                setNavWidth(width => clampPaneWidth(width + delta, MIN_NAV_WIDTH, MAX_NAV_WIDTH))
              }}
              onDoubleClick={() => setNavWidth(DEFAULT_NAV_WIDTH)}
            />
            {hasOpenedTerminal ? (
              <div
                className={
                  !settingsOpen && mainPane === 'terminal'
                    ? 'flex min-h-0 min-w-0 flex-1'
                    : 'hidden'
                }
              >
                <Suspense fallback={<PaneLoadingFallback />}>
                  <TerminalView
                    visible={!settingsOpen && mainPane === 'terminal'}
                    pendingOpenRequest={pendingTerminalOpen}
                    onClearPendingRequest={() => setPendingTerminalOpen(null)}
                    onClose={() => setMainPane('connections')}
                  />
                </Suspense>
              </div>
            ) : null}
            {settingsOpen ? (
              <Suspense fallback={<PaneLoadingFallback />}>
                <SettingsView
                  section={settingsSection}
                  onSectionChange={setSettingsSection}
                  onClose={() => setSettingsOpen(false)}
                />
              </Suspense>
            ) : mainPane === 'terminal' ? null : mainPane === 'serial-ports' ? (
              <Suspense fallback={<PaneLoadingFallback />}>
                <SerialPortsView />
              </Suspense>
            ) : mainPane === 'utilities' ? (
              <Suspense fallback={<PaneLoadingFallback />}>
                <UtilitiesView
                  initialTarget={utilitiesTarget}
                  onClose={() => {
                    setUtilitiesTarget(undefined)
                    setMainPane('connections')
                  }}
                />
              </Suspense>
            ) : mainPane === 'containers' ? (
              <Suspense fallback={<PaneLoadingFallback />}>
                <ContainersView />
              </Suspense>
            ) : (
              <>
                <ConnectionTable />
                <Splitter
                  label="Resize inspector"
                  onDrag={delta => {
                    setInspectorWidth(width =>
                      clampPaneWidth(width - delta, MIN_INSPECTOR_WIDTH, MAX_INSPECTOR_WIDTH),
                    )
                  }}
                  onDoubleClick={() => setInspectorWidth(DEFAULT_INSPECTOR_WIDTH)}
                />
                <Inspector width={effectiveInspector} />
              </>
            )}
          </div>
          <StatusBar
            notice={notice}
            busy={pending > 0}
            onBack={
              settingsOpen
                ? () => setSettingsOpen(false)
                : mainPane !== 'connections'
                  ? () => setMainPane('connections')
                  : undefined
            }
          />
          <Suspense fallback={null}>
            {paletteOpen ? (
              <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
            ) : null}
            {quickConnectOpen ? (
              <QuickConnectModal open={quickConnectOpen} onClose={() => setQuickConnectOpen(false)} />
            ) : null}
            {connectionEditor !== null ? (
              <ConnectionModal editor={connectionEditor} onClose={() => setConnectionEditor(null)} />
            ) : null}
            {vaultModal !== null ? (
              <VaultModals modal={vaultModal} onClose={() => setVaultModal(null)} />
            ) : null}
            {confirmState !== null ? (
              <ConfirmDialog options={confirmState} onClose={() => setConfirmState(null)} />
            ) : null}
            {identitiesOpen ? (
              <IdentitiesModal open={identitiesOpen} onOpenChange={setIdentitiesOpen} />
            ) : null}
            {bulkSshProbeScope !== null ? (
              <BulkSshProbeModal scope={bulkSshProbeScope} onClose={() => setBulkSshProbeScope(null)} />
            ) : null}
            {snapshot.tour.open ? <TourModal /> : null}
            {updateModalOpen ? (
              <UpdateModal
                open={updateModalOpen}
                onOpenChange={setUpdateModalOpen}
                updateState={updateState}
                onSkip={handleSkipUpdate}
              />
            ) : null}
          </Suspense>
          <ToastStack toasts={toasts} onDismiss={dismissToast} onToggleExpand={toggleToastExpand} />
          {unlockingVault ? (
            <div
              role="status"
              aria-live="polite"
              className="fixed inset-0 z-[80] flex items-center justify-center bg-black/45"
            >
              <div className="flex items-center gap-2.5 rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] px-4 py-3 text-[12.5px] font-medium text-[var(--text-primary)] shadow-[var(--shadow-panel)]">
                <Loader2 size={15} className="animate-spin text-[var(--accent)]" />
                <span>Unlocking ‘{snapshot.activeVault.name}’…</span>
              </div>
            </div>
          ) : null}
        </div>
      </WorkspaceContext.Provider>
    </TooltipProvider>
    </I18nProvider>
  )
}
