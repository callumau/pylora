import { Loader2, Radar, RotateCcw, TriangleAlert } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { api } from '@/lib/api'
import type {
  BulkSshProbePlanDto,
  BulkSshProbeResultDto,
  BulkSshProbeScope,
  BulkSshProbeTargetDto,
} from '@/lib/types'
import { cn } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { Badge, Button, FormError, Modal } from '@/components/ui'

type RowStatus = 'queued' | 'running' | 'ready' | 'failed'

interface ProbeRow {
  target: BulkSshProbeTargetDto
  status: RowStatus
  result: BulkSshProbeResultDto | null
  error: string | null
  selected: boolean
}

const TIER_ORDER = ['PostQuantum', 'Modern', 'Compat', 'Legacy', 'AncientLegacy']

function tierTone(tier: string): 'green' | 'accent' | 'amber' | 'red' | 'neutral' {
  switch (tier) {
    case 'PostQuantum':
      return 'green'
    case 'Modern':
      return 'accent'
    case 'Compat':
      return 'amber'
    case 'Legacy':
      return 'amber'
    case 'AncientLegacy':
      return 'amber'
    default:
      return 'neutral'
  }
}

function isRowApplicable(row: ProbeRow): boolean {
  return (
    row.status === 'ready' &&
    row.result !== null &&
    row.result.tier !== row.target.currentTier
  )
}

function isDowngrade(currentTier: string | null, newTier: string): boolean {
  if (!currentTier) return false
  const from = TIER_ORDER.indexOf(currentTier)
  const to = TIER_ORDER.indexOf(newTier)
  return from >= 0 && to > from
}

export default function BulkSshProbeModal({
  scope,
  onClose,
}: {
  scope: BulkSshProbeScope | null
  onClose: () => void
}) {
  const { run } = useWorkspace()
  const [plan, setPlan] = useState<BulkSshProbePlanDto | null>(null)
  const [rows, setRows] = useState<ProbeRow[]>([])
  const [loadError, setLoadError] = useState<string | null>(null)
  const [loadingPlan, setLoadingPlan] = useState(false)
  const [running, setRunning] = useState(false)
  const [applying, setApplying] = useState(false)
  const cancelledRef = useRef(false)
  const runRef = useRef(0)

  const patchRow = (connectionId: string, patch: Partial<ProbeRow>) => {
    setRows(current =>
      current.map(row => (row.target.connectionId === connectionId ? { ...row, ...patch } : row)),
    )
  }

  useEffect(() => {
    if (!scope) return
    cancelledRef.current = false
    const runId = ++runRef.current
    let cancelled = false
    setPlan(null)
    setRows([])
    setLoadError(null)
    setRunning(false)
    setLoadingPlan(true)

    const probeIds = async (ids: string[], targets: BulkSshProbeTargetDto[]) => {
      const byId = new Map(targets.map(target => [target.connectionId, target]))
      setRunning(true)
      let next = 0
      const worker = async () => {
        while (!cancelled && !cancelledRef.current) {
          const id = ids[next]
          next += 1
          if (id === undefined) return
          const target = byId.get(id)
          if (!target) continue
          patchRow(id, { status: 'running', error: null, result: null, selected: false })
          try {
            const result = await api.probeSshCiphersDryRun(id)
            if (cancelled || cancelledRef.current || runRef.current !== runId) return
            patchRow(id, {
              status: 'ready',
              result,
              error: null,
              selected: result.tier !== target.currentTier,
            })
          } catch (error) {
            if (cancelled || cancelledRef.current || runRef.current !== runId) return
            patchRow(id, {
              status: 'failed',
              result: null,
              selected: false,
              error: error instanceof Error ? error.message : String(error),
            })
          }
        }
      }
      await Promise.all([worker(), worker(), worker(), worker()])
      if (!cancelled && !cancelledRef.current && runRef.current === runId) {
        setRunning(false)
      }
    }

    void (async () => {
      try {
        const nextPlan = await api.prepareBulkSshProbe(
          scope.kind === 'vault' ? scope.vaultRoot : null,
          scope.kind === 'folder' ? scope.folderId : null,
        )
        if (cancelled || cancelledRef.current || runRef.current !== runId) return
        setPlan(nextPlan)
        setLoadingPlan(false)
        const initial: ProbeRow[] = nextPlan.targets.map(target => ({
          target,
          status: 'queued',
          result: null,
          error: null,
          selected: false,
        }))
        setRows(initial)
        if (initial.length > 0) {
          void probeIds(
            initial.map(row => row.target.connectionId),
            nextPlan.targets,
          )
        }
      } catch (error) {
        if (cancelled || cancelledRef.current || runRef.current !== runId) return
        setLoadingPlan(false)
        setLoadError(error instanceof Error ? error.message : String(error))
      }
    })()

    return () => {
      cancelled = true
      cancelledRef.current = true
      runRef.current += 1
      setRunning(false)
    }
  }, [scope])

  const close = () => {
    cancelledRef.current = true
    runRef.current += 1
    setRunning(false)
    onClose()
  }

  const retryFailed = () => {
    if (!plan || running) return
    const failed = rows.filter(row => row.status === 'failed')
    if (failed.length === 0) return
    cancelledRef.current = false
    const runId = ++runRef.current
    setRows(current =>
      current.map(row =>
        row.status === 'failed'
          ? { ...row, status: 'queued', error: null, result: null, selected: false }
          : row,
      ),
    )
    const ids = failed.map(row => row.target.connectionId)
    const targets = plan.targets
    void (async () => {
      setRunning(true)
      let next = 0
      const worker = async () => {
        while (!cancelledRef.current && runRef.current === runId) {
          const id = ids[next]
          next += 1
          if (id === undefined) return
          const target = targets.find(row => row.connectionId === id)
          if (!target) continue
          patchRow(id, { status: 'running', error: null, result: null, selected: false })
          try {
            const result = await api.probeSshCiphersDryRun(id)
            if (cancelledRef.current || runRef.current !== runId) return
            patchRow(id, {
              status: 'ready',
              result,
              error: null,
              selected: result.tier !== target.currentTier,
            })
          } catch (error) {
            if (cancelledRef.current || runRef.current !== runId) return
            patchRow(id, {
              status: 'failed',
              result: null,
              selected: false,
              error: error instanceof Error ? error.message : String(error),
            })
          }
        }
      }
      await Promise.all([worker(), worker(), worker(), worker()])
      if (!cancelledRef.current && runRef.current === runId) setRunning(false)
    })()
  }

  const succeeded = rows.filter(row => row.status === 'ready').length
  const failedCount = rows.filter(row => row.status === 'failed').length
  const completed = succeeded + failedCount
  const total = rows.length
  const selectedRows = rows.filter(row => row.selected && isRowApplicable(row))
  const progress = total > 0 ? Math.round((completed / total) * 100) : 0

  const toggleRow = (connectionId: string, checked: boolean) => {
    setRows(current =>
      current.map(row =>
        row.target.connectionId === connectionId
          ? { ...row, selected: checked && isRowApplicable(row) }
          : row,
      ),
    )
  }
  const selectAll = () =>
    setRows(current =>
      current.map(row => ({ ...row, selected: isRowApplicable(row) })),
    )
  const selectNone = () =>
    setRows(current => current.map(row => ({ ...row, selected: false })))

  const apply = async () => {
    if (!plan || selectedRows.length === 0 || running || applying) return
    setApplying(true)
    const items = selectedRows
      .filter(row => isRowApplicable(row))
      .map(row => ({
        connectionId: row.target.connectionId,
        tier: row.result!.tier,
      }))
    const next = await run(api.applyBulkSshProbes(plan.vaultRoot, items))
    setApplying(false)
    if (next) close()
  }

  return (
    <Modal
      open={scope !== null}
      onOpenChange={open => {
        if (!open) close()
      }}
      title="Probe SSH Ciphers…"
      description={
        scope
          ? `Scan SSH connections in '${scope.label}', review the negotiated tiers, then apply the ones you select. Probing changes nothing until you apply.`
          : undefined
      }
      icon={<Radar size={16} />}
      size="xl"
      footer={
        <>
          {!running && failedCount > 0 ? (
            <Button variant="subtle" onClick={retryFailed} disabled={applying}>
              <RotateCcw size={14} />
              Retry failed ({failedCount})
            </Button>
          ) : null}
          <Button variant="secondary" onClick={close} disabled={applying}>
            Cancel
          </Button>
          <Button
            variant="primary"
            onClick={() => void apply()}
            disabled={running || selectedRows.length === 0 || applying}
          >
            {applying ? <Loader2 size={14} className="animate-spin" /> : null}
            Apply Selected ({selectedRows.length})
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        <FormError message={loadError} />
        {loadingPlan ? (
          <p className="flex items-center gap-2 text-[12.5px] text-[var(--text-muted)]">
            <Loader2 size={14} className="animate-spin" />
            Loading SSH connections…
          </p>
        ) : null}

        {plan && total > 0 ? (
          <>
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between gap-3 text-[12px]">
                <span className="font-medium text-[var(--text-primary)]">
                  {running
                    ? `Probing ${completed} of ${total}…`
                    : `Completed: ${succeeded} succeeded, ${failedCount} failed`}
                </span>
                <span className="mono text-[var(--text-muted)]">{progress}%</span>
              </div>
              <div className="h-1.5 overflow-hidden rounded-full bg-[var(--bg-hover)]">
                <div
                  className="h-full rounded-full bg-[var(--accent)] transition-[width] duration-300"
                  style={{ width: `${progress}%` }}
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button variant="ghost" size="xs" onClick={selectAll} disabled={applying}>
                Select all
              </Button>
              <Button variant="ghost" size="xs" onClick={selectNone} disabled={applying}>
                Select none
              </Button>
            </div>
          </>
        ) : null}

        {plan && total === 0 && !loadingPlan ? (
          <p className="py-6 text-center text-[12.5px] text-[var(--text-muted)]">
            No SSH connections found in this scope.
          </p>
        ) : null}

        {total > 0 ? (
          <div className="max-h-[46vh] overflow-y-auto rounded-lg border border-[var(--border-color)]">
            {rows.map(row => {
              const result = row.result
              const unchanged =
                result !== null && result.tier === row.target.currentTier
              const downgrade = result ? isDowngrade(row.target.currentTier, result.tier) : false
              const warning =
                result && (result.warnings.length > 0 || downgrade)
                  ? (result.warnings[0] ??
                    `Downgrade: ${row.target.currentTier ?? '—'} → ${result.tier}`)
                  : null
              return (
                <div
                  key={row.target.connectionId}
                  className="flex items-start gap-2.5 border-b border-[var(--border-color)]/60 px-3 py-2.5 last:border-b-0"
                >
                  <input
                    type="checkbox"
                    className="mt-0.5 h-4 w-4 shrink-0 accent-[var(--accent)] disabled:opacity-40"
                    checked={row.selected && isRowApplicable(row)}
                    disabled={!isRowApplicable(row) || applying}
                    onChange={event => toggleRow(row.target.connectionId, event.target.checked)}
                    aria-label={`Apply probed tier to ${row.target.name}`}
                  />
                  <div className="flex min-w-0 flex-1 flex-col gap-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="truncate text-[13px] font-medium text-[var(--text-primary)]">
                        {row.target.name}
                      </span>
                      {row.target.folderName ? (
                        <Badge tone="neutral">{row.target.folderName}</Badge>
                      ) : null}
                      <span className="mono truncate text-[11.5px] text-[var(--text-muted)]">
                        {row.target.host}:{row.target.port ?? 22}
                      </span>
                    </div>
                    {row.target.resolveError ? (
                      <p className="text-[11.5px] text-[var(--amber)]">
                        Host resolution: {row.target.resolveError}
                      </p>
                    ) : null}
                    {warning ? (
                      <p className="flex items-start gap-1 text-[11.5px] leading-snug text-[var(--amber)]">
                        <TriangleAlert size={12} className="mt-px shrink-0" />
                        <span>{warning}</span>
                      </p>
                    ) : null}
                    {row.status === 'failed' && row.error ? (
                      <p className="text-[11.5px] leading-snug text-[var(--red)]">{row.error}</p>
                    ) : null}
                  </div>
                  <div className="flex shrink-0 flex-col items-end gap-1">
                    {row.status === 'queued' ? (
                      <span className="text-[11.5px] text-[var(--text-muted)]">Queued</span>
                    ) : row.status === 'running' ? (
                      <span className="flex items-center gap-1.5 text-[11.5px] text-[var(--text-muted)]">
                        <Loader2 size={12} className="animate-spin text-[var(--accent)]" />
                        Probing…
                      </span>
                    ) : row.status === 'failed' ? (
                      <Badge tone="red">Failed</Badge>
                    ) : result ? (
                      <>
                        <Badge
                          tone={tierTone(result.tier)}
                          className={
                            unchanged ? 'border-sky-500/30 bg-sky-500/10 text-sky-400' : undefined
                          }
                        >
                          {unchanged
                            ? 'Unchanged'
                            : `${row.target.currentTier ?? '—'} → ${result.tier}`}
                        </Badge>
                        <span
                          className={cn(
                            'text-[10.5px]',
                            unchanged ? 'text-[var(--text-muted)]' : 'text-[var(--green)]',
                          )}
                        >
                          {unchanged ? result.tier : 'Ready'}
                        </span>
                      </>
                    ) : null}
                  </div>
                </div>
              )
            })}
          </div>
        ) : null}
      </div>
    </Modal>
  )
}
