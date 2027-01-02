import '@xterm/xterm/css/xterm.css'
import { Terminal as XTerm } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import {
  AlertTriangle,
  ArrowDownToLine,
  ArrowLeft,
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  CornerDownLeft,
  Eraser,
  Loader2,
  Minus,
  PanelRightClose,
  PanelRightOpen,
  Play,
  Plus,
  RotateCw,
  Send,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal as TerminalIcon,
  Trash2,
  X,
} from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { api, subscribeTerminalEvents } from '@/lib/api'
import type {
  AiExecutionPolicyId,
  AiTerminalSettingsBundleDto,
  ClassifiedCommandSuggestionDto,
  DeviceProfileId,
  TerminalEventDto,
  TerminalSessionInfoDto,
  ThemePaletteDto,
} from '@/lib/types'
import { cn } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { Badge, Button, IconButton, Select, Tooltip } from '@/components/ui'

const POLICY_OPTIONS: { value: AiExecutionPolicyId; label: string }[] = [
  { value: 'auto-read-only-strict', label: 'Auto Read-Only (Strict)' },
  { value: 'auto-read-only-general', label: 'Auto Read-Only (General)' },
  { value: 'suggest-only', label: 'Suggest Only' },
  { value: 'auto-approve', label: 'Auto-Approve (High Risk)' },
]

const DEVICE_PROFILE_OPTIONS: { value: DeviceProfileId; label: string }[] = [
  { value: 'auto', label: 'Auto-detect' },
  { value: 'linux', label: 'Linux / Unix' },
  { value: 'network-device', label: 'Network Device' },
  { value: 'cisco-arista', label: 'Cisco / Arista' },
  { value: 'huawei-h3c', label: 'Huawei / H3C' },
  { value: 'juniper-junos', label: 'Juniper Junos' },
  { value: 'mikrotik-router-os', label: 'MikroTik RouterOS' },
  { value: 'forti-os-pan-os', label: 'FortiOS / PAN-OS' },
]

interface SuggestionCardState extends ClassifiedCommandSuggestionDto {
  id: string
  draftCommand: string
  status: 'pending' | 'autofilled' | 'executed' | 'skipped'
}

type FeedItem =
  | { id: string; kind: 'user'; text: string; timestamp: number }
  | {
      id: string
      kind: 'step-auto'
      stepNumber: number
      summary: string | null
      command: string
      output: string
    }
  | {
      id: string
      kind: 'suggestions'
      summary: string
      cards: SuggestionCardState[]
    }
  | { id: string; kind: 'done'; summary: string }
  | { id: string; kind: 'error'; error: string }

interface SessionAiState {
  running: boolean
  thinkingLabel: string | null
  feed: FeedItem[]
}

const EMPTY_AI_STATE: SessionAiState = {
  running: false,
  thinkingLabel: null,
  feed: [],
}

/** Cap per-session AI feed cards to keep memory and render cost O(1). */
const MAX_FEED_ITEMS = 120
/** Cap queued PTY output before an xterm pane registers its writer. */
const MAX_PENDING_OUTPUT_BYTES = 256 * 1024

function appendFeedItem(feed: FeedItem[], item: FeedItem): FeedItem[] {
  if (feed.length >= MAX_FEED_ITEMS) {
    return [...feed.slice(feed.length - MAX_FEED_ITEMS + 1), item]
  }
  return [...feed, item]
}

interface XtermPaneHandle {
  focus: () => void
  clear: () => void
  getSelection: () => string
  refit: () => void
}

function buildXtermTheme(palette: ThemePaletteDto) {
  return {
    background: palette.canvas,
    foreground: palette.text,
    cursor: palette.accent,
    cursorAccent: palette.canvas,
    selectionBackground: `${palette.accent}44`,
    black: palette.canvas,
    red: palette.red,
    green: palette.green,
    yellow: palette.amber,
    blue: palette.accent,
    magenta: palette.accent,
    cyan: palette.green,
    white: palette.text,
    brightBlack: palette.muted,
    brightRed: palette.red,
    brightGreen: palette.green,
    brightYellow: palette.amber,
    brightBlue: palette.accent,
    brightMagenta: palette.accent,
    brightCyan: palette.green,
    brightWhite: palette.text,
  }
}

function isNetworkProfile(profile: DeviceProfileId): boolean {
  return (
    profile === 'network-device' ||
    profile === 'cisco-arista' ||
    profile === 'huawei-h3c' ||
    profile === 'juniper-junos' ||
    profile === 'mikrotik-router-os' ||
    profile === 'forti-os-pan-os'
  )
}

function XtermPane({
  sessionId,
  active,
  palette,
  fontSize,
  fontFamily,
  registerWriter,
  registerFocus,
}: {
  sessionId: string
  active: boolean
  palette: ThemePaletteDto
  fontSize: number
  fontFamily: string | null
  registerWriter: (sessionId: string, writeFn: ((chunk: string) => void) | null) => void
  registerFocus: (sessionId: string, handle: XtermPaneHandle | null) => void
}) {
  const hostRef = useRef<HTMLDivElement>(null)
  const termRef = useRef<XTerm | null>(null)
  const fitRef = useRef<FitAddon | null>(null)

  useEffect(() => {
    const el = hostRef.current
    if (!el) return
    const term = new XTerm({
      cursorBlink: true,
      cursorStyle: 'block',
      fontSize: Math.max(11, Math.min(18, fontSize)),
      fontFamily: fontFamily
        ? `"${fontFamily}", "JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, monospace`
        : '"JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, monospace',
      theme: buildXtermTheme(palette),
      scrollback: 5000,
      convertEol: false,
      allowProposedApi: false,
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(el)
    termRef.current = term
    fitRef.current = fit

    const dataDisposable = term.onData(data => {
      void api.terminalWrite(sessionId, data)
    })

    const syncFit = () => {
      if (el.clientWidth === 0 || el.clientHeight === 0) return
      try {
        fit.fit()
        if (term.cols > 0 && term.rows > 0) {
          void api.terminalResize(sessionId, term.cols, term.rows)
        }
      } catch {
        // Container may be hidden while another tab is active.
      }
    }

    syncFit()
    let resizeRaf: number | null = null
    const observer = new ResizeObserver(() => {
      if (resizeRaf !== null) return
      resizeRaf = window.requestAnimationFrame(() => {
        resizeRaf = null
        syncFit()
      })
    })
    observer.observe(el)

    // Coalesce rapid PTY output bursts into a single `term.write` per
    // animation frame (or immediately above 32 KiB) so high-throughput dumps
    // stay smooth without flooding xterm's main-thread layout pass.
    let writeQueue: string[] = []
    let writeQueuedBytes = 0
    let writeRaf: number | null = null
    const flushWrites = () => {
      if (writeRaf !== null) {
        window.cancelAnimationFrame(writeRaf)
        writeRaf = null
      }
      if (writeQueue.length === 0) return
      const payload = writeQueue.length === 1 ? writeQueue[0] : writeQueue.join('')
      writeQueue = []
      writeQueuedBytes = 0
      term.write(payload)
    }

    registerWriter(sessionId, chunk => {
      writeQueue.push(chunk)
      writeQueuedBytes += chunk.length
      if (writeQueuedBytes >= 32 * 1024) {
        flushWrites()
      } else if (writeRaf === null) {
        writeRaf = window.requestAnimationFrame(flushWrites)
      }
    })
    registerFocus(sessionId, {
      focus: () => term.focus(),
      clear: () => {
        // Flush any rAF-batched output first and sequence `clear()` behind
        // xterm's async write queue so pre-clear output never reappears.
        flushWrites()
        term.write('', () => term.clear())
      },
      getSelection: () => term.getSelection(),
      refit: syncFit,
    })

    return () => {
      registerWriter(sessionId, null)
      registerFocus(sessionId, null)
      if (writeRaf !== null) window.cancelAnimationFrame(writeRaf)
      writeQueue = []
      writeQueuedBytes = 0
      if (resizeRaf !== null) window.cancelAnimationFrame(resizeRaf)
      observer.disconnect()
      dataDisposable.dispose()
      term.dispose()
      termRef.current = null
      fitRef.current = null
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId])

  useEffect(() => {
    const term = termRef.current
    if (!term) return
    term.options.theme = buildXtermTheme(palette)
    term.options.fontSize = Math.max(10, Math.min(22, fontSize))
    if (fontFamily) {
      term.options.fontFamily = `"${fontFamily}", "JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, monospace`
    }
    const el = hostRef.current
    if (el && el.clientWidth > 0 && el.clientHeight > 0) {
      try {
        fitRef.current?.fit()
        if (term.cols > 0 && term.rows > 0) {
          void api.terminalResize(sessionId, term.cols, term.rows)
        }
      } catch {
        // Ignore while hidden.
      }
    }
  }, [palette, fontSize, fontFamily, sessionId])

  useEffect(() => {
    if (!active) return
    const timer = window.setTimeout(() => {
      try {
        fitRef.current?.fit()
        const term = termRef.current
        if (term && term.cols > 0 && term.rows > 0) {
          void api.terminalResize(sessionId, term.cols, term.rows)
          term.focus()
        }
      } catch {
        // Ignore fit errors during unmount.
      }
    }, 30)
    return () => window.clearTimeout(timer)
  }, [active, sessionId])

  return (
    <div
      className={cn(
        'relative min-h-0 flex-1 overflow-hidden p-2',
        active ? 'flex flex-col' : 'hidden',
      )}
    >
      <div ref={hostRef} className="min-h-0 w-full flex-1" />
    </div>
  )
}

function AutoStepCard({
  stepNumber,
  summary,
  command,
  output,
}: {
  stepNumber: number
  summary: string | null
  command: string
  output: string
}) {
  const [expanded, setExpanded] = useState(false)
  return (
    <div className="rounded-lg border border-[var(--green-border)]/70 bg-[var(--bg-canvas)] p-2.5 text-[11.5px]">
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--tone-green-fg)]">
          <ShieldCheck size={12} />
          Read-Only Auto Step {stepNumber}
        </span>
        <button
          type="button"
          onClick={() => setExpanded(value => !value)}
          className="inline-flex items-center gap-1 text-[10.5px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
        >
          {expanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
          {expanded ? 'Hide output' : 'Output'}
        </button>
      </div>
      {summary ? <p className="mt-1 text-[11px] text-[var(--text-muted)]">{summary}</p> : null}
      <code className="mono mt-1.5 block overflow-x-auto rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-2 py-1 text-[11px] text-[var(--text-primary)]">
        $ {command}
      </code>
      {expanded ? (
        <pre className="mono mt-1.5 max-h-40 overflow-auto whitespace-pre-wrap break-words rounded border border-[var(--border-color)] bg-[var(--bg-panel)] p-2 text-[10.5px] text-[var(--text-secondary)]">
          {output.trim() || '(no output captured)'}
        </pre>
      ) : null}
    </div>
  )
}

export default function TerminalView({
  visible = true,
  pendingOpenRequest,
  onClearPendingRequest,
  onClose,
}: {
  visible?: boolean
  pendingOpenRequest:
    | { id: number; kind: 'focus-or-local' }
    | { id: number; kind: 'local' }
    | { id: number; kind: 'ssh'; connectionId: string }
    | null
  onClearPendingRequest: () => void
  onClose: () => void
}) {
  const { snapshot, notify, openSettings } = useWorkspace()
  const [sessions, setSessions] = useState<TerminalSessionInfoDto[]>([])
  const [activeId, setActiveId] = useState<string | null>(null)
  const [aiBundle, setAiBundle] = useState<AiTerminalSettingsBundleDto | null>(null)
  const [aiPanelOpen, setAiPanelOpen] = useState(true)
  const [aiStates, setAiStates] = useState<Record<string, SessionAiState>>({})
  const [promptDraft, setPromptDraft] = useState('')
  const [includeContext, setIncludeContext] = useState(true)
  const [opening, setOpening] = useState(false)
  const [savingHostPolicy, setSavingHostPolicy] = useState(false)
  const [listenerReady, setListenerReady] = useState(false)
  const [fontSizeDelta, setFontSizeDelta] = useState(0)

  const writersRef = useRef(new Map<string, (chunk: string) => void>())
  const handlesRef = useRef(new Map<string, XtermPaneHandle>())
  const pendingOutputRef = useRef(new Map<string, { chunks: string[]; bytes: number }>())
  const handledRequestIdRef = useRef<number>(0)
  const sessionsCountRef = useRef(0)
  const feedEndRef = useRef<HTMLDivElement>(null)
  sessionsCountRef.current = sessions.length

  const effectiveFontSize = Math.max(10, Math.min(22, snapshot.settings.fontSize + fontSizeDelta))

  const registerWriter = useCallback(
    (sessionId: string, writeFn: ((chunk: string) => void) | null) => {
      if (writeFn) {
        writersRef.current.set(sessionId, writeFn)
        const queued = pendingOutputRef.current.get(sessionId)
        if (queued && queued.chunks.length > 0) {
          for (const chunk of queued.chunks) writeFn(chunk)
          pendingOutputRef.current.delete(sessionId)
        }
      } else {
        writersRef.current.delete(sessionId)
      }
    },
    [],
  )

  const registerFocus = useCallback((sessionId: string, handle: XtermPaneHandle | null) => {
    if (handle) handlesRef.current.set(sessionId, handle)
    else handlesRef.current.delete(sessionId)
  }, [])

  const refreshSessions = useCallback(async () => {
    try {
      const list = await api.terminalListSessions()
      setSessions(list)
      setActiveId(current => {
        if (current && list.some(s => s.sessionId === current)) return current
        return list[0]?.sessionId ?? null
      })
    } catch (cause: unknown) {
      notify(cause instanceof Error ? cause.message : String(cause), 'error')
    }
  }, [notify])

  const loadAiSettings = useCallback(async () => {
    try {
      const bundle = await api.getAiTerminalSettings()
      setAiBundle(bundle)
      setIncludeContext(bundle.settings.includeTerminalContextByDefault)
    } catch (cause: unknown) {
      notify(cause instanceof Error ? cause.message : String(cause), 'error')
    }
  }, [notify])

  useEffect(() => {
    void refreshSessions()
    void loadAiSettings()
  }, [refreshSessions, loadAiSettings])

  // Subscribe to live terminal output, status, and AI assistant updates.
  useEffect(() => {
    let unlisten: (() => void) | null = null
    let cancelled = false
    const handleEvent = (payload: TerminalEventDto) => {
      if (payload.event === 'output') {
        const writer = writersRef.current.get(payload.sessionId)
        if (writer) {
          writer(payload.data)
        } else {
          const entry = pendingOutputRef.current.get(payload.sessionId) ?? { chunks: [], bytes: 0 }
          entry.chunks.push(payload.data)
          entry.bytes += payload.data.length
          while (entry.bytes > MAX_PENDING_OUTPUT_BYTES && entry.chunks.length > 1) {
            const dropped = entry.chunks.shift()
            if (dropped) entry.bytes -= dropped.length
          }
          pendingOutputRef.current.set(payload.sessionId, entry)
        }
        return
      }
      if (payload.event === 'status') {
        setSessions(current =>
          current.map(session =>
            session.sessionId === payload.sessionId
              ? {
                  ...session,
                  exited: payload.exited,
                  exitCode: payload.exitCode,
                  inConfigMode: payload.inConfigMode,
                  keepalivePausedIdle: payload.keepalivePausedIdle,
                }
              : session,
          ),
        )
        return
      }
      if (payload.event === 'ai-update') {
        setAiStates(current => {
          const prev = current[payload.sessionId] ?? EMPTY_AI_STATE
          if (payload.kind === 'thinking') {
            return {
              ...current,
              [payload.sessionId]: {
                ...prev,
                running: true,
                thinkingLabel: payload.summary ?? 'Thinking…',
              },
            }
          }
          if (payload.kind === 'step-auto') {
            return {
              ...current,
              [payload.sessionId]: {
                ...prev,
                running: true,
                feed: appendFeedItem(prev.feed, {
                  id: `${payload.runId}-step-${payload.stepNumber ?? prev.feed.length}`,
                  kind: 'step-auto',
                  stepNumber: payload.stepNumber ?? 1,
                  summary: payload.summary,
                  command: payload.command ?? '',
                  output: payload.output ?? '',
                }),
              },
            }
          }
          if (payload.kind === 'suggestions') {
            const cards: SuggestionCardState[] = payload.suggestions.map((item, idx) => ({
              ...item,
              id: `${payload.runId}-cmd-${idx}`,
              draftCommand: item.command,
              status: 'pending',
            }))
            return {
              ...current,
              [payload.sessionId]: {
                running: false,
                thinkingLabel: null,
                feed: appendFeedItem(prev.feed, {
                  id: `${payload.runId}-suggestions`,
                  kind: 'suggestions',
                  summary: payload.summary ?? 'Review the suggested commands below.',
                  cards,
                }),
              },
            }
          }
          if (payload.kind === 'done') {
            return {
              ...current,
              [payload.sessionId]: {
                running: false,
                thinkingLabel: null,
                feed: appendFeedItem(prev.feed, {
                  id: `${payload.runId}-done`,
                  kind: 'done',
                  summary: payload.summary ?? 'Done.',
                }),
              },
            }
          }
          return {
            ...current,
            [payload.sessionId]: {
              running: false,
              thinkingLabel: null,
              feed: appendFeedItem(prev.feed, {
                id: `${payload.runId}-err-${Date.now()}`,
                kind: 'error',
                error: payload.error ?? 'AI request failed',
              }),
            },
          }
        })
      }
    }

    void subscribeTerminalEvents(handleEvent).then(dispose => {
      if (cancelled) {
        dispose()
      } else {
        unlisten = dispose
        setListenerReady(true)
      }
    })
    return () => {
      cancelled = true
      setListenerReady(false)
      unlisten?.()
    }
  }, [])

  const openLocalTab = useCallback(async () => {
    setOpening(true)
    try {
      const info = await api.terminalOpenLocal(110, 32)
      setSessions(current => [...current, info])
      setActiveId(info.sessionId)
    } catch (cause: unknown) {
      notify(cause instanceof Error ? cause.message : String(cause), 'error')
    } finally {
      setOpening(false)
    }
  }, [notify])

  const openSshTab = useCallback(
    async (connectionId: string) => {
      setOpening(true)
      try {
        const info = await api.terminalOpenSsh(connectionId, 110, 32)
        setSessions(current => [...current, info])
        setActiveId(info.sessionId)
      } catch (cause: unknown) {
        notify(cause instanceof Error ? cause.message : String(cause), 'error')
      } finally {
        setOpening(false)
      }
    },
    [notify],
  )

  // Handle pending open requests coming from Navigator, ConnectionTable, or Inspector.
  // Waits for the event subscription (`listenerReady`) and deduplicates by monotonic
  // request `id` so the initial PTY banner is never dropped and React StrictMode never opens two tabs.
  useEffect(() => {
    if (!pendingOpenRequest || !listenerReady) return
    if (handledRequestIdRef.current === pendingOpenRequest.id) return
    handledRequestIdRef.current = pendingOpenRequest.id
    onClearPendingRequest()
    if (pendingOpenRequest.kind === 'local') {
      void openLocalTab()
    } else if (pendingOpenRequest.kind === 'focus-or-local') {
      if (sessionsCountRef.current === 0) {
        void openLocalTab()
      }
    } else {
      void openSshTab(pendingOpenRequest.connectionId)
    }
  }, [pendingOpenRequest, listenerReady, onClearPendingRequest, openLocalTab, openSshTab])

  // Keyboard shortcut: Ctrl+Shift+A toggles AI sidebar while terminal pane is visible.
  useEffect(() => {
    if (!visible) return
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key.toLowerCase() === 'a') {
        event.preventDefault()
        setAiPanelOpen(open => !open)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [visible])

  // Refit and focus active terminal when returning to the AI Terminal pane.
  useEffect(() => {
    if (!visible || !activeId) return
    const frame = window.requestAnimationFrame(() => {
      const handle = handlesRef.current.get(activeId)
      handle?.refit()
      handle?.focus()
    })
    return () => window.cancelAnimationFrame(frame)
  }, [visible, activeId])

  const activeSession = useMemo(
    () => sessions.find(session => session.sessionId === activeId) ?? null,
    [sessions, activeId],
  )
  const activeAi = activeSession ? (aiStates[activeSession.sessionId] ?? EMPTY_AI_STATE) : EMPTY_AI_STATE

  useEffect(() => {
    if (!visible) return
    feedEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
  }, [activeAi.feed.length, visible])

  const reconnectActive = async () => {
    if (!activeSession || opening) return
    const oldId = activeSession.sessionId
    const targetConnId = activeSession.connectionId
    await closeTab(oldId)
    if (targetConnId) {
      await openSshTab(targetConnId)
    } else {
      await openLocalTab()
    }
  }

  const copyActiveSelection = async () => {
    if (!activeSession) return
    const selected = handlesRef.current.get(activeSession.sessionId)?.getSelection() ?? ''
    if (!selected) {
      notify('Highlight text in the terminal to copy it to the clipboard', 'info')
      return
    }
    try {
      await navigator.clipboard.writeText(selected)
      notify('Copied terminal selection to clipboard', 'success')
    } catch {
      notify('Clipboard write is not available in this window', 'warning')
    }
  }

  const clearActiveScreen = () => {
    if (!activeSession) return
    handlesRef.current.get(activeSession.sessionId)?.clear()
    handlesRef.current.get(activeSession.sessionId)?.focus()
  }

  const clearActiveFeed = () => {
    if (!activeSession) return
    setAiStates(current => ({
      ...current,
      [activeSession.sessionId]: {
        ...(current[activeSession.sessionId] ?? EMPTY_AI_STATE),
        feed: [],
      },
    }))
  }

  const closeTab = async (sessionId: string) => {
    try {
      await api.terminalClose(sessionId)
    } catch {
      // Ignore already-closed sessions.
    }
    pendingOutputRef.current.delete(sessionId)
    setSessions(current => {
      const remaining = current.filter(item => item.sessionId !== sessionId)
      setActiveId(prev =>
        prev === sessionId ? (remaining[remaining.length - 1]?.sessionId ?? null) : prev,
      )
      return remaining
    })
  }

  const updatePolicy = async (
    nextPolicy: AiExecutionPolicyId,
    nextProfile: DeviceProfileId,
    persistForHost = false,
  ) => {
    if (!activeSession) return
    if (persistForHost) setSavingHostPolicy(true)
    try {
      const updated = await api.terminalUpdateSessionPolicy(
        activeSession.sessionId,
        nextPolicy,
        nextProfile,
        persistForHost,
      )
      setSessions(current =>
        current.map(item => (item.sessionId === updated.sessionId ? updated : item)),
      )
      if (persistForHost) {
        notify(`Saved AI policy & device profile for '${activeSession.title}'`, 'success')
        void loadAiSettings()
      }
    } catch (cause: unknown) {
      notify(cause instanceof Error ? cause.message : String(cause), 'error')
    } finally {
      setSavingHostPolicy(false)
    }
  }

  const submitPrompt = async (overrideText?: string) => {
    if (!activeSession) return
    const text = (overrideText ?? promptDraft).trim()
    if (!text) return
    if (!overrideText) setPromptDraft('')
    setAiStates(current => {
      const prev = current[activeSession.sessionId] ?? EMPTY_AI_STATE
      return {
        ...current,
        [activeSession.sessionId]: {
          ...prev,
          running: true,
          thinkingLabel: 'Preparing prompt…',
          feed: appendFeedItem(prev.feed, {
            id: `user-${Date.now()}`,
            kind: 'user',
            text,
            timestamp: Date.now(),
          }),
        },
      }
    })
    try {
      await api.terminalAiPrompt(activeSession.sessionId, text, includeContext)
    } catch (cause: unknown) {
      const message = cause instanceof Error ? cause.message : String(cause)
      setAiStates(current => {
        const prev = current[activeSession.sessionId] ?? EMPTY_AI_STATE
        return {
          ...current,
          [activeSession.sessionId]: {
            ...prev,
            running: false,
            thinkingLabel: null,
            feed: appendFeedItem(prev.feed, {
              id: `err-${Date.now()}`,
              kind: 'error',
              error: message,
            }),
          },
        }
      })
    }
  }

  const stopAi = async () => {
    if (!activeSession) return
    try {
      await api.terminalAiCancel(activeSession.sessionId)
    } catch {
      // Ignore cancel errors.
    }
  }

  const updateCard = (
    itemId: string,
    cardId: string,
    updater: (card: SuggestionCardState) => SuggestionCardState,
  ) => {
    if (!activeSession) return
    setAiStates(current => {
      const prev = current[activeSession.sessionId]
      if (!prev) return current
      return {
        ...current,
        [activeSession.sessionId]: {
          ...prev,
          feed: prev.feed.map(item =>
            item.id === itemId && item.kind === 'suggestions'
              ? { ...item, cards: item.cards.map(c => (c.id === cardId ? updater(c) : c)) }
              : item,
          ),
        },
      }
    })
  }

  const autofillCard = async (itemId: string, card: SuggestionCardState) => {
    if (!activeSession) return
    const cmd = card.draftCommand.replace(/[\r\n]+/g, ' ').trim()
    if (!cmd) return
    try {
      // Autofill writes command WITHOUT Enter so the operator can inspect/edit in the terminal.
      await api.terminalWrite(activeSession.sessionId, cmd)
      updateCard(itemId, card.id, current => ({ ...current, status: 'autofilled' }))
      handlesRef.current.get(activeSession.sessionId)?.focus()
      notify('Autofilled into terminal input — press Enter when ready', 'success')
    } catch (cause: unknown) {
      notify(cause instanceof Error ? cause.message : String(cause), 'error')
    }
  }

  const approveAndRunCard = async (itemId: string, card: SuggestionCardState) => {
    if (!activeSession || card.verdict === 'blocked-by-deny-list') return
    const cmd = card.draftCommand.replace(/[\r\n]+/g, ' ').trim()
    if (!cmd) return
    try {
      await api.terminalWrite(activeSession.sessionId, `${cmd}\r`)
      updateCard(itemId, card.id, current => ({ ...current, status: 'executed' }))
      handlesRef.current.get(activeSession.sessionId)?.focus()
    } catch (cause: unknown) {
      notify(cause instanceof Error ? cause.message : String(cause), 'error')
    }
  }

  const activeProviderLabel = useMemo(() => {
    if (!aiBundle) return 'pi.dev'
    return (
      aiBundle.providers.find(p => p.id === aiBundle.settings.provider)?.label ??
      aiBundle.settings.provider
    )
  }, [aiBundle])

  const quickStarters = activeSession && isNetworkProfile(activeSession.deviceProfile)
    ? [
        'Check interface status and errors',
        'Inspect routing table, VLANs and CPU health',
        'Diagnose BGP / OSPF neighbour state',
      ]
    : [
        'Update system packages safely',
        'Check disk usage, memory and failed services',
        'Inspect open ports and network connectivity',
      ]

  return (
    <section className="flex min-h-0 min-w-0 flex-1 flex-col bg-[var(--bg-canvas)]">
      {/* TUI Top Tab Strip */}
      <div className="flex h-10 shrink-0 items-center gap-1.5 border-b border-[var(--border-color)] bg-[var(--bg-panel)] px-2">
        <Button variant="ghost" size="xs" onClick={onClose} title="Back to connections">
          <ArrowLeft size={13} />
          Catalogue
        </Button>

        <div className="h-4 w-px bg-[var(--border-color)]" />

        <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
          {sessions.map(session => {
            const active = session.sessionId === activeId
            const dotClass = session.exited
              ? 'bg-[var(--text-muted)]'
              : session.inConfigMode
                ? 'bg-[var(--amber)]'
                : 'bg-[var(--green)]'
            return (
              <div
                key={session.sessionId}
                role="tab"
                aria-selected={active}
                onClick={() => setActiveId(session.sessionId)}
                className={cn(
                  'group flex h-7 max-w-[210px] shrink-0 cursor-pointer items-center gap-1.5 rounded-md border px-2 text-[12px] transition-colors',
                  active
                    ? 'border-[var(--accent-border)] bg-[var(--accent-tint)] font-medium text-[var(--text-primary)]'
                    : 'border-transparent bg-transparent text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]',
                )}
              >
                <span className={cn('h-1.5 w-1.5 shrink-0 rounded-full', dotClass)} />
                {session.kind === 'ssh' ? (
                  <Server size={12} className="shrink-0 opacity-80" />
                ) : (
                  <TerminalIcon size={12} className="shrink-0 opacity-80" />
                )}
                <span className="truncate" title={session.hostLabel ?? session.title}>
                  {session.title}
                </span>
                <button
                  type="button"
                  aria-label={`Close ${session.title}`}
                  onClick={event => {
                    event.stopPropagation()
                    void closeTab(session.sessionId)
                  }}
                  className="ml-0.5 rounded p-0.5 text-[var(--text-muted)] opacity-60 hover:bg-[var(--bg-surface)] hover:text-[var(--text-primary)] hover:opacity-100"
                >
                  <X size={11} />
                </button>
              </div>
            )
          })}

          <Button
            variant="secondary"
            size="xs"
            disabled={opening}
            onClick={() => void openLocalTab()}
            title="Open a new local terminal tab"
          >
            {opening ? <Loader2 size={12} className="animate-spin" /> : <Plus size={12} />}
            Local
          </Button>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <Button
            variant={aiPanelOpen ? 'primary' : 'secondary'}
            size="xs"
            onClick={() => setAiPanelOpen(open => !open)}
            title="Toggle AI Co-Pilot sidebar (Ctrl+Shift+A)"
          >
            <Sparkles size={12} />
            AI Co-Pilot
            <span className="mono hidden rounded bg-black/15 px-1 text-[10px] sm:inline">
              {activeProviderLabel}
            </span>
            {aiPanelOpen ? <PanelRightClose size={12} /> : <PanelRightOpen size={12} />}
          </Button>
          <IconButton
            size="xs"
            label="AI Terminal settings"
            onClick={() => openSettings('ai-terminal')}
          >
            <Settings size={14} />
          </IconButton>
        </div>
      </div>

      {/* Main Split: Framed Normal Terminal + Collapsible AI TUI Co-Pilot */}
      {activeSession ? (
        <div className="flex min-h-0 flex-1">
          {/* Left: TUI-Framed Normal Interactive Terminal */}
          <div className="flex min-h-0 min-w-0 flex-1 flex-col bg-[var(--bg-canvas)]">
            {/* Compact TUI Control Strip */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-color)] bg-[var(--bg-surface)]/55 px-3 py-1.5 text-[11.5px]">
              <div className="flex min-w-0 items-center gap-2">
                <span className="mono truncate font-semibold text-[var(--text-primary)]">
                  {activeSession.hostLabel ?? 'Local shell'}
                </span>
                {activeSession.exited ? (
                  <>
                    <Badge tone="amber">
                      Exited{activeSession.exitCode !== null ? ` (${activeSession.exitCode})` : ''}
                    </Badge>
                    <Button
                      variant="primary"
                      size="xs"
                      disabled={opening}
                      onClick={() => void reconnectActive()}
                      title="Close this exited tab and open a fresh session"
                    >
                      <RotateCw size={11} />
                      Reconnect
                    </Button>
                  </>
                ) : (
                  <Badge tone="green">Live PTY</Badge>
                )}
                {activeSession.inConfigMode ? (
                  <span className="inline-flex items-center gap-1 rounded border border-[var(--amber-border)] bg-[var(--amber-tint)] px-2 py-0.5 text-[10.5px] font-semibold text-[var(--amber)]">
                    <AlertTriangle size={11} />
                    Config mode · Auto-run paused
                  </span>
                ) : null}
                {activeSession.keepaliveIntervalSecs > 0 ? (
                  <Tooltip
                    label={
                      activeSession.keepalivePausedIdle
                        ? 'Idle limit reached — anti-idle keep-alive paused so the remote switch can time out securely.'
                        : activeSession.keepaliveMaxIdleMins > 0
                          ? `Anti-idle keep-alive every ${activeSession.keepaliveIntervalSecs}s; pauses after ${activeSession.keepaliveMaxIdleMins} min without typing.`
                          : `Anti-idle keep-alive every ${activeSession.keepaliveIntervalSecs}s.`
                    }
                  >
                    <span
                      className={cn(
                        'inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10.5px]',
                        activeSession.keepalivePausedIdle
                          ? 'border-[var(--amber-border)] bg-[var(--amber-tint)] text-[var(--amber)]'
                          : 'border-[var(--border-color)] bg-[var(--bg-panel)] text-[var(--text-muted)]',
                      )}
                    >
                      <Clock size={10} />
                      {activeSession.keepalivePausedIdle
                        ? 'Keep-alive paused (idle cap)'
                        : `Keep-alive ${activeSession.keepaliveIntervalSecs}s`}
                    </span>
                  </Tooltip>
                ) : null}
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <div className="w-[152px]">
                  <Select
                    ariaLabel="Target device profile"
                    title={
                      activeSession.connectionId
                        ? 'Target OS or network device profile for AI read-only command allowlists. Applies to this tab now; click Save for host to remember locally.'
                        : 'Target OS or network device profile for AI read-only command allowlists. Applies to this tab immediately.'
                    }
                    value={activeSession.deviceProfile}
                    onValueChange={value =>
                      void updatePolicy(activeSession.policy, value as DeviceProfileId, false)
                    }
                    options={DEVICE_PROFILE_OPTIONS}
                  />
                </div>
                <div className="w-[214px] shrink-0">
                  <Select
                    ariaLabel="AI command execution policy"
                    title={
                      activeSession.connectionId
                        ? 'Controls whether read-only commands may run automatically or require your approval. Applies to this tab now; click Save for host to remember locally.'
                        : 'Controls whether read-only commands may run automatically or require your approval. Applies to this tab immediately.'
                    }
                    value={activeSession.policy}
                    onValueChange={value =>
                      void updatePolicy(
                        value as AiExecutionPolicyId,
                        activeSession.deviceProfile,
                        false,
                      )
                    }
                    options={POLICY_OPTIONS}
                  />
                </div>
                {activeSession.connectionId ? (
                  <Button
                    variant="secondary"
                    size="xs"
                    disabled={savingHostPolicy}
                    onClick={() =>
                      void updatePolicy(activeSession.policy, activeSession.deviceProfile, true)
                    }
                    title="Remember this risk policy and device profile for this host locally (never pushed to Git)"
                  >
                    <Check size={12} />
                    Save for host
                  </Button>
                ) : null}
                <div className="flex items-center gap-0.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-0.5 py-0.5">
                  <IconButton
                    size="xs"
                    label="Copy selected terminal text"
                    onClick={() => void copyActiveSelection()}
                  >
                    <Copy size={12} />
                  </IconButton>
                  <IconButton
                    size="xs"
                    label="Clear terminal screen"
                    onClick={clearActiveScreen}
                  >
                    <Eraser size={12} />
                  </IconButton>
                  <IconButton
                    size="xs"
                    label="Decrease terminal font size"
                    onClick={() => setFontSizeDelta(delta => Math.max(-4, delta - 1))}
                  >
                    <Minus size={11} />
                  </IconButton>
                  <button
                    type="button"
                    onClick={() => setFontSizeDelta(0)}
                    title="Reset terminal font size"
                    className="mono px-1 text-[10.5px] text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                  >
                    {effectiveFontSize}
                  </button>
                  <IconButton
                    size="xs"
                    label="Increase terminal font size"
                    onClick={() => setFontSizeDelta(delta => Math.min(8, delta + 1))}
                  >
                    <Plus size={11} />
                  </IconButton>
                </div>
              </div>
            </div>

            {/* Mounted xterm.js panes (kept alive across tab switches) */}
            <div className="relative flex min-h-0 flex-1 flex-col bg-[var(--bg-canvas)]">
              {sessions.map(session => (
                <XtermPane
                  key={session.sessionId}
                  sessionId={session.sessionId}
                  active={visible && session.sessionId === activeId}
                  palette={snapshot.settings.activePalette}
                  fontSize={effectiveFontSize}
                  fontFamily={snapshot.settings.fontFamily}
                  registerWriter={registerWriter}
                  registerFocus={registerFocus}
                />
              ))}
            </div>

            {/* TUI Bottom Guardrail Status Strip */}
            <div className="flex h-7 shrink-0 items-center justify-between gap-2 border-t border-[var(--border-color)] bg-[var(--bg-panel)] px-3 text-[10.5px] text-[var(--text-muted)]">
              <span className="truncate">
                Interactive PTY · Type directly or use <span className="font-medium text-[var(--text-primary)]">AI Co-Pilot</span> to autofill / approve commands
              </span>
              <span className="hidden shrink-0 items-center gap-1.5 sm:inline-flex">
                <ShieldCheck size={11} className="text-[var(--green)]" />
                Secrets redacted before AI · Shared MCP read-only &amp; deny list active
              </span>
            </div>
          </div>

          {/* Right: Collapsible AI Co-Pilot TUI Sidebar */}
          {aiPanelOpen ? (
            <aside className="flex w-[390px] shrink-0 flex-col border-l border-[var(--border-color)] bg-[var(--bg-panel)]">
              <div className="flex items-center justify-between gap-2 border-b border-[var(--border-color)] px-3 py-2">
                <div className="flex min-w-0 items-center gap-2">
                  <Sparkles size={14} className="shrink-0 text-[var(--accent)]" />
                  <div className="min-w-0">
                    <p className="truncate text-[12.5px] font-semibold">AI Terminal Assistant</p>
                    <p className="truncate text-[10.5px] text-[var(--text-muted)]">
                      {activeProviderLabel} ·{' '}
                      {POLICY_OPTIONS.find(p => p.value === activeSession.policy)?.label}
                    </p>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  {activeAi.feed.length > 0 ? (
                    <IconButton
                      size="xs"
                      label="Clear AI assistant feed"
                      onClick={clearActiveFeed}
                    >
                      <Trash2 size={12} />
                    </IconButton>
                  ) : null}
                  <button
                    type="button"
                    onClick={() => openSettings('mcp')}
                    className="rounded px-1.5 py-0.5 text-[10.5px] text-[var(--accent)] hover:bg-[var(--bg-hover)]"
                    title="Edit shared read-only allowlists and custom deny list"
                  >
                    Guardrails
                  </button>
                </div>
              </div>

              {/* Feed */}
              <div className="min-h-0 flex-1 space-y-2.5 overflow-y-auto p-3">
                {activeAi.feed.length === 0 ? (
                  <div className="space-y-3 rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] p-3 text-[11.5px]">
                    <p className="font-medium text-[var(--text-primary)]">
                      Describe what you want to inspect, troubleshoot, or change.
                    </p>
                    <p className="leading-relaxed text-[var(--text-muted)]">
                      In <span className="font-medium text-[var(--text-primary)]">Auto Read-Only</span>{' '}
                      mode, the assistant explores read-only state first (using your existing
                      read-only allowlists and block list), then pauses for your approval on any
                      command that changes the host or switch.
                    </p>
                    <div className="space-y-1.5 pt-1">
                      <p className="text-[10.5px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                        Quick prompts
                      </p>
                      {quickStarters.map(starter => (
                        <button
                          key={starter}
                          type="button"
                          onClick={() => void submitPrompt(starter)}
                          className="block w-full rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-2.5 py-1.5 text-left text-[11.5px] text-[var(--text-primary)] transition-colors hover:border-[var(--accent-border)] hover:bg-[var(--accent-tint)]"
                        >
                          {starter}
                        </button>
                      ))}
                    </div>
                  </div>
                ) : null}

                {activeAi.feed.map(item => {
                  if (item.kind === 'user') {
                    return (
                      <div
                        key={item.id}
                        className="ml-6 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-tint)] px-3 py-2 text-[12px] text-[var(--text-primary)]"
                      >
                        {item.text}
                      </div>
                    )
                  }
                  if (item.kind === 'step-auto') {
                    return (
                      <AutoStepCard
                        key={item.id}
                        stepNumber={item.stepNumber}
                        summary={item.summary}
                        command={item.command}
                        output={item.output}
                      />
                    )
                  }
                  if (item.kind === 'done') {
                    return (
                      <div
                        key={item.id}
                        className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] p-2.5 text-[12px] leading-relaxed text-[var(--text-primary)]"
                      >
                        {item.summary}
                      </div>
                    )
                  }
                  if (item.kind === 'error') {
                    return (
                      <div
                        key={item.id}
                        className="flex items-start gap-2 rounded-lg border border-[var(--red-border)] bg-[var(--red-tint)] p-2.5 text-[11.5px] text-[var(--tone-red-fg)]"
                      >
                        <ShieldAlert size={14} className="mt-0.5 shrink-0" />
                        <span className="break-words">{item.error}</span>
                      </div>
                    )
                  }

                  // Command Approval Cards
                  return (
                    <div key={item.id} className="space-y-2">
                      <p className="text-[12px] leading-relaxed text-[var(--text-primary)]">
                        {item.summary}
                      </p>
                      {item.cards.map(card => {
                        const edited = card.draftCommand.trim() !== card.command.trim()
                        const verdictTone =
                          card.verdict === 'blocked-by-deny-list'
                            ? 'red'
                            : edited || card.verdict === 'needs-approval'
                              ? 'amber'
                              : 'green'
                        const verdictLabel =
                          card.verdict === 'blocked-by-deny-list'
                            ? 'Blocked by Deny List'
                            : edited
                              ? 'Edited by Operator'
                              : card.verdict === 'read-only'
                                ? 'Read-Only'
                                : 'Approval Required'
                        const done = card.status === 'executed' || card.status === 'skipped'
                        return (
                          <div
                            key={card.id}
                            className={cn(
                              'rounded-lg border bg-[var(--bg-canvas)] p-2.5 transition-opacity',
                              card.verdict === 'blocked-by-deny-list'
                                ? 'border-[var(--red-border)]'
                                : card.verdict === 'needs-approval'
                                  ? 'border-[var(--amber-border)]'
                                  : 'border-[var(--border-color)]',
                              done && 'opacity-65',
                            )}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <Badge tone={verdictTone}>{verdictLabel}</Badge>
                              {card.status === 'autofilled' ? (
                                <span className="text-[10.5px] font-medium text-[var(--accent)]">
                                  Autofilled in terminal
                                </span>
                              ) : card.status === 'executed' ? (
                                <span className="text-[10.5px] font-medium text-[var(--tone-green-fg)]">
                                  Sent to terminal
                                </span>
                              ) : card.status === 'skipped' ? (
                                <span className="text-[10.5px] text-[var(--text-muted)]">
                                  Skipped
                                </span>
                              ) : null}
                            </div>

                            <input
                              value={card.draftCommand}
                              disabled={done || card.verdict === 'blocked-by-deny-list'}
                              aria-label="Suggested command"
                              onChange={event =>
                                updateCard(item.id, card.id, current => ({
                                  ...current,
                                  draftCommand: event.target.value,
                                }))
                              }
                              className="mono mt-2 w-full rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-2 py-1.5 text-[11.5px] text-[var(--text-primary)] outline-none focus:border-[var(--accent-border)] disabled:opacity-70"
                              spellCheck={false}
                            />

                            <p className="mt-1.5 text-[11px] leading-snug text-[var(--text-muted)]">
                              {card.explanation}
                            </p>
                            {card.verdict !== 'read-only' ? (
                              <p className="mt-1 text-[10.5px] leading-snug text-[var(--text-secondary)]">
                                Guard: {card.guardReason}
                              </p>
                            ) : null}

                            {!done ? (
                              <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                                {card.verdict !== 'blocked-by-deny-list' ? (
                                  <>
                                    <Button
                                      variant="secondary"
                                      size="xs"
                                      onClick={() => void autofillCard(item.id, card)}
                                      title="Insert into terminal prompt without pressing Enter"
                                    >
                                      <ArrowDownToLine size={12} />
                                      Autofill
                                    </Button>
                                    <Button
                                      variant="primary"
                                      size="xs"
                                      onClick={() => void approveAndRunCard(item.id, card)}
                                      title="Approve and execute immediately in the terminal"
                                    >
                                      <Play size={11} />
                                      Approve &amp; Run
                                    </Button>
                                  </>
                                ) : (
                                  <span className="text-[10.5px] font-medium text-[var(--tone-red-fg)]">
                                    Blocked by your custom deny list — edit Guardrails to allow.
                                  </span>
                                )}
                                <Button
                                  variant="ghost"
                                  size="xs"
                                  className="ml-auto"
                                  onClick={() =>
                                    updateCard(item.id, card.id, current => ({
                                      ...current,
                                      status: 'skipped',
                                    }))
                                  }
                                >
                                  Skip
                                </Button>
                              </div>
                            ) : null}
                          </div>
                        )
                      })}
                    </div>
                  )
                })}

                {activeAi.running ? (
                  <div className="flex items-center gap-2 rounded-md border border-[var(--accent-border)] bg-[var(--accent-tint)] px-2.5 py-2 text-[11.5px] text-[var(--tone-accent-fg)]">
                    <Loader2 size={13} className="animate-spin shrink-0" />
                    <span className="truncate">{activeAi.thinkingLabel ?? 'Working…'}</span>
                  </div>
                ) : null}
                <div ref={feedEndRef} />
              </div>

              {/* Prompt Composer */}
              <div className="border-t border-[var(--border-color)] bg-[var(--bg-canvas)]/70 p-2.5">
                <textarea
                  value={promptDraft}
                  onChange={event => setPromptDraft(event.target.value)}
                  onKeyDown={event => {
                    if (event.nativeEvent.isComposing || event.keyCode === 229) return
                    if (event.key === 'Enter' && !event.shiftKey) {
                      event.preventDefault()
                      if (!activeAi.running) void submitPrompt()
                    }
                  }}
                  rows={2}
                  disabled={activeSession.exited}
                  placeholder={`Ask ${activeProviderLabel} to inspect, diagnose, or suggest commands…`}
                  className="w-full resize-none rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-2.5 py-2 text-[12px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)] focus:border-[var(--accent-border)]"
                />
                <div className="mt-2 flex items-center justify-between gap-2">
                  <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
                    <input
                      type="checkbox"
                      checked={includeContext}
                      onChange={event => setIncludeContext(event.target.checked)}
                      className="h-3.5 w-3.5 accent-[var(--accent)]"
                    />
                    Include terminal output
                  </label>

                  <div className="flex items-center gap-1.5">
                    {activeAi.running ? (
                      <Button variant="danger" size="xs" onClick={() => void stopAi()}>
                        <Square size={11} />
                        Stop
                      </Button>
                    ) : (
                      <Button
                        variant="primary"
                        size="xs"
                        disabled={activeSession.exited || promptDraft.trim() === ''}
                        onClick={() => void submitPrompt()}
                      >
                        <Send size={11} />
                        Ask
                        <CornerDownLeft size={10} className="opacity-70" />
                      </Button>
                    )}
                  </div>
                </div>
              </div>
            </aside>
          ) : null}
        </div>
      ) : (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 px-6 text-center">
          <span className="flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]">
            <Sparkles size={22} />
          </span>
          <div>
            <p className="text-[14px] font-semibold">AI-Assisted Terminal</p>
            <p className="mt-1 max-w-md text-[12px] leading-relaxed text-[var(--text-muted)]">
              Open a local shell here, or right-click any SSH host or network switch in your vault
              and choose <span className="font-medium text-[var(--text-primary)]">AI-Assisted Terminal</span>.
              Read-only exploration runs safely under your existing guardrails; mutating commands
              always pause for your Autofill or Approve &amp; Run action.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="primary" size="sm" disabled={opening} onClick={() => void openLocalTab()}>
              <TerminalIcon size={14} />
              Open Local Terminal
            </Button>
            <Button variant="secondary" size="sm" onClick={() => openSettings('ai-terminal')}>
              <Settings size={14} />
              Configure AI Provider
            </Button>
          </div>
        </div>
      )}
    </section>
  )
}
