import {
  Activity,
  Download,
  Globe,
  Loader2,
  Network,
  Pause,
  Play,
  Trash2,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { api } from '@/lib/api'
import type {
  DnsLookupResultDto,
  PingSampleDto,
  TcpCheckResultDto,
  TracerouteResultDto,
} from '@/lib/types'
import { cn } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import {
  Badge,
  Button,
  Field,
  FormError,
  inputClass,
  PaneHeader,
  Select,
} from '@/components/ui'

type UtilitiesTab = 'ping' | 'traceroute' | 'tcp-dns'
type Tone = 'green' | 'amber' | 'red' | 'muted'

const INTERVAL_OPTIONS = [
  { value: '500', label: '500 ms' },
  { value: '1000', label: '1 s' },
  { value: '2000', label: '2 s' },
  { value: '5000', label: '5 s' },
]

const MAX_HOP_OPTIONS = [
  { value: '15', label: '15 hops' },
  { value: '20', label: '20 hops' },
  { value: '30', label: '30 hops' },
]

const PORT_PRESETS = [
  { port: 22, label: 'SSH' },
  { port: 80, label: 'HTTP' },
  { port: 443, label: 'HTTPS' },
  { port: 3389, label: 'RDP' },
  { port: 5900, label: 'VNC' },
  { port: 5432, label: 'PG' },
  { port: 3306, label: 'MySQL' },
  { port: 6379, label: 'Redis' },
]

const PING_GRAPH_WIDTH = 680
const PING_GRAPH_HEIGHT = 190
const PING_GRAPH_PAD_LEFT = 44
const PING_GRAPH_PAD_RIGHT = 12
const PING_GRAPH_PAD_TOP = 14
const PING_GRAPH_PAD_BOTTOM = 22

function latencyTone(value: number | null): Tone {
  if (value === null) return 'muted'
  if (value < 50) return 'green'
  if (value <= 150) return 'amber'
  return 'red'
}

function lossTone(value: number | null): Tone {
  if (value === null) return 'muted'
  return value === 0 ? 'green' : 'red'
}

function toneClass(tone: Tone): string {
  if (tone === 'green') return 'text-[var(--green)]'
  if (tone === 'amber') return 'text-[var(--amber)]'
  if (tone === 'red') return 'text-[var(--red)]'
  return 'text-[var(--text-muted)]'
}

function barColor(tone: Tone): string {
  if (tone === 'green') return 'var(--green)'
  if (tone === 'amber') return 'var(--amber)'
  if (tone === 'red') return 'var(--red)'
  return 'var(--text-muted)'
}

function formatLatency(value: number | null): string {
  if (value === null) return '—'
  return `${value.toFixed(value < 10 ? 2 : 1)} ms`
}

function formatClock(epochMs: number): string {
  const date = new Date(epochMs)
  if (Number.isNaN(date.getTime())) return '—'
  return date.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
}

function formatElapsed(elapsedMs: number): string {
  const totalSeconds = Math.max(0, Math.floor(elapsedMs / 1000))
  const hours = Math.floor(totalSeconds / 3600)
  const minutes = Math.floor((totalSeconds % 3600) / 60)
  const seconds = totalSeconds % 60
  return [hours, minutes, seconds].map(part => String(part).padStart(2, '0')).join(':')
}

function csvCell(value: string | number | boolean | null | undefined): string {
  let text = value === null || value === undefined ? '' : String(value)
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`
  }
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`
  }
  return text
}

function csvRow(cells: (string | number | boolean | null | undefined)[]): string {
  return `${cells.map(csvCell).join(',')}\n`
}

function downloadCsv(filename: string, contents: string): void {
  const blob = new Blob([contents], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 0)
}

function safeTargetSlug(target: string): string {
  const slug = target.trim().replace(/[^A-Za-z0-9._-]+/g, '-')
  return slug.length > 0 ? slug : 'target'
}

function pingCsv(samples: PingSampleDto[]): string {
  let csv = csvRow(['seq', 'timestamp_ms', 'target', 'reachable', 'rtt_ms', 'ttl', 'error'])
  for (const sample of samples) {
    csv += csvRow([
      sample.seq,
      sample.timestamp_ms,
      sample.target,
      sample.reachable,
      sample.rtt_ms === null ? '' : sample.rtt_ms.toFixed(3),
      sample.ttl ?? '',
      sample.error ?? '',
    ])
  }
  return csv
}

function tracerouteCsv(result: TracerouteResultDto): string {
  let csv = csvRow(['hop', 'host', 'ip', 'rtt_ms', 'timed_out'])
  for (const hop of result.hops) {
    const rtts = hop.rtt_ms
      .map(rtt => (rtt === null ? '*' : rtt.toFixed(3)))
      .join(';')
    csv += csvRow([hop.hop, hop.host ?? '', hop.ip ?? '', rtts, hop.timed_out])
  }
  return csv
}

function pingStats(samples: PingSampleDto[]) {
  const rtts = samples
    .filter(sample => sample.reachable && sample.rtt_ms !== null)
    .map(sample => sample.rtt_ms as number)
  const sent = samples.length
  const received = rtts.length
  const loss = sent === 0 ? null : ((sent - received) / sent) * 100
  const min = rtts.length > 0 ? Math.min(...rtts) : null
  const max = rtts.length > 0 ? Math.max(...rtts) : null
  const avg = rtts.length > 0 ? rtts.reduce((sum, value) => sum + value, 0) / rtts.length : null
  let jitter: number | null = null
  if (rtts.length >= 2) {
    let total = 0
    for (let index = 1; index < rtts.length; index += 1) {
      total += Math.abs(rtts[index] - rtts[index - 1])
    }
    jitter = total / (rtts.length - 1)
  }
  return { sent, received, loss, min, avg, max, jitter }
}

function KpiCard({
  label,
  value,
  tone,
}: {
  label: string
  value: string
  tone: Tone
}) {
  return (
    <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] px-3 py-2.5">
      <p className="text-[10.5px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
        {label}
      </p>
      <p className={cn('mono mt-1 text-[16px] font-semibold', toneClass(tone))}>{value}</p>
    </div>
  )
}

function LatencyGraph({ samples }: { samples: PingSampleDto[] }) {
  const visible = samples.slice(-60)
  const plotWidth = PING_GRAPH_WIDTH - PING_GRAPH_PAD_LEFT - PING_GRAPH_PAD_RIGHT
  const plotHeight = PING_GRAPH_HEIGHT - PING_GRAPH_PAD_TOP - PING_GRAPH_PAD_BOTTOM
  const baseline = PING_GRAPH_PAD_TOP + plotHeight
  const rtts = visible
    .map(sample => (sample.reachable ? sample.rtt_ms : null))
    .filter((value): value is number => value !== null)
  const peak = rtts.length > 0 ? Math.max(...rtts) : 0
  const scaleMax = Math.max(50, peak * 1.15)

  const xFor = (index: number): number => {
    if (visible.length <= 1) return PING_GRAPH_PAD_LEFT + plotWidth / 2
    return PING_GRAPH_PAD_LEFT + (index / (visible.length - 1)) * plotWidth
  }
  const yFor = (rtt: number): number =>
    PING_GRAPH_PAD_TOP + plotHeight - (rtt / scaleMax) * plotHeight

  const segments: { x: number; y: number }[][] = []
  const timeouts: { x: number }[] = []
  let current: { x: number; y: number }[] = []
  visible.forEach((sample, index) => {
    const x = xFor(index)
    const rtt = sample.reachable ? sample.rtt_ms : null
    if (rtt === null) {
      if (current.length > 0) {
        segments.push(current)
        current = []
      }
      timeouts.push({ x })
      return
    }
    current.push({ x, y: yFor(rtt) })
  })
  if (current.length > 0) segments.push(current)

  return (
    <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
          <Activity size={12} className="text-[var(--accent)]" />
          Live latency (last 60 samples)
        </span>
        <span className="mono text-[10.5px] text-[var(--text-muted)]">
          scale 0–{Math.round(scaleMax)} ms
        </span>
      </div>
      <svg
        viewBox={`0 0 ${PING_GRAPH_WIDTH} ${PING_GRAPH_HEIGHT}`}
        className="h-[190px] w-full"
        role="img"
        aria-label="Live ping latency graph"
        preserveAspectRatio="none"
      >
        <defs>
          <linearGradient id="pylora-ping-area" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.32" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.02" />
          </linearGradient>
        </defs>
        {[0, 1, 2, 3, 4].map(step => {
          const y = PING_GRAPH_PAD_TOP + (plotHeight * step) / 4
          const value = Math.round(scaleMax * (1 - step / 4))
          return (
            <g key={step}>
              <line
                x1={PING_GRAPH_PAD_LEFT}
                y1={y}
                x2={PING_GRAPH_WIDTH - PING_GRAPH_PAD_RIGHT}
                y2={y}
                stroke="var(--border-color)"
                strokeWidth="1"
                strokeDasharray={step === 4 ? undefined : '3 4'}
              />
              <text
                x={PING_GRAPH_PAD_LEFT - 6}
                y={y + 3}
                textAnchor="end"
                fontSize="9"
                fill="var(--text-muted)"
              >
                {value}
              </text>
            </g>
          )
        })}
        {segments.map((segment, index) => {
          if (segment.length === 0) return null
          const points = segment.map(point => `${point.x.toFixed(1)},${point.y.toFixed(1)}`).join(' ')
          const areaPoints = [
            `${segment[0].x.toFixed(1)},${baseline.toFixed(1)}`,
            points,
            `${segment[segment.length - 1].x.toFixed(1)},${baseline.toFixed(1)}`,
          ].join(' ')
          return (
            <g key={index}>
              <polygon points={areaPoints} fill="url(#pylora-ping-area)" />
              <polyline
                points={points}
                fill="none"
                stroke="var(--accent)"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              {segment.map((point, pointIndex) => (
                <circle
                  key={pointIndex}
                  cx={point.x}
                  cy={point.y}
                  r="2"
                  fill="var(--accent)"
                />
              ))}
            </g>
          )
        })}
        {timeouts.map((marker, index) => (
          <g key={`timeout-${index}`}>
            <line
              x1={marker.x}
              y1={PING_GRAPH_PAD_TOP}
              x2={marker.x}
              y2={baseline}
              stroke="var(--red)"
              strokeWidth="1"
              strokeDasharray="2 3"
              opacity="0.45"
            />
            <circle cx={marker.x} cy={baseline - 3} r="3" fill="var(--red)" />
          </g>
        ))}
        {visible.length === 0 ? (
          <text
            x={PING_GRAPH_WIDTH / 2}
            y={PING_GRAPH_HEIGHT / 2}
            textAnchor="middle"
            fontSize="12"
            fill="var(--text-muted)"
          >
            Start pinging to plot latency
          </text>
        ) : null}
      </svg>
    </div>
  )
}

function ContinuousPingPanel({
  target,
  onTargetChange,
}: {
  target: string
  onTargetChange: (value: string) => void
}) {
  const [intervalValue, setIntervalValue] = useState('1000')
  const [running, setRunning] = useState(false)
  const [samples, setSamples] = useState<PingSampleDto[]>([])
  const [elapsedMs, setElapsedMs] = useState(0)
  const [error, setError] = useState<string | null>(null)

  const runTokenRef = useRef(0)
  const seqRef = useRef(0)
  const targetRef = useRef(target)
  const intervalRef = useRef(1000)
  const elapsedAccumRef = useRef(0)
  const skipElapsedCleanupRef = useRef(false)
  targetRef.current = target
  intervalRef.current = Number(intervalValue) || 1000

  useEffect(() => {
    if (!running) return
    const startedAt = Date.now()
    const update = () => {
      setElapsedMs(elapsedAccumRef.current + (Date.now() - startedAt))
    }
    update()
    const timer = window.setInterval(update, 250)
    return () => {
      window.clearInterval(timer)
      if (skipElapsedCleanupRef.current) {
        skipElapsedCleanupRef.current = false
        return
      }
      elapsedAccumRef.current += Date.now() - startedAt
      setElapsedMs(elapsedAccumRef.current)
    }
  }, [running])

  useEffect(() => {
    if (!running) return
    let cancelled = false
    let timer: number | null = null
    const token = ++runTokenRef.current

    const tick = async () => {
      if (cancelled || runTokenRef.current !== token) return
      const currentTarget = targetRef.current.trim()
      if (!currentTarget) {
        setError('Enter a target hostname or IP address')
        setRunning(false)
        return
      }
      seqRef.current += 1
      const seq = seqRef.current
      setError(null)
      try {
        const sample = await api.netPingOnce(currentTarget, seq, 2000)
        if (cancelled || runTokenRef.current !== token) return
        setSamples(current => [...current.slice(-999), sample])
      } catch (cause) {
        if (cancelled || runTokenRef.current !== token) return
        setError(cause instanceof Error ? cause.message : String(cause))
        setRunning(false)
        return
      }
      if (cancelled || runTokenRef.current !== token) return
      timer = window.setTimeout(() => {
        void tick()
      }, intervalRef.current)
    }

    void tick()
    return () => {
      cancelled = true
      if (timer !== null) window.clearTimeout(timer)
    }
  }, [running])

  const clearPing = () => {
    runTokenRef.current += 1
    if (running) skipElapsedCleanupRef.current = true
    setRunning(false)
    setSamples([])
    seqRef.current = 0
    elapsedAccumRef.current = 0
    setElapsedMs(0)
    setError(null)
  }

  const stats = pingStats(samples)
  const exportCsv = () => {
    downloadCsv(
      `pylora-ping-${safeTargetSlug(target)}.csv`,
      pingCsv(samples),
    )
  }

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
        <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_150px_auto] md:items-end">
          <Field label="Target" htmlFor="utilities-ping-target">
            <input
              id="utilities-ping-target"
              value={target}
              onChange={event => onTargetChange(event.target.value)}
              placeholder="example.com or 1.1.1.1"
              className={cn(inputClass, 'mono')}
              spellCheck={false}
              autoComplete="off"
            />
          </Field>
          <Field label="Interval" htmlFor="utilities-ping-interval">
            <Select
              id="utilities-ping-interval"
              value={intervalValue}
              onValueChange={setIntervalValue}
              options={INTERVAL_OPTIONS}
              ariaLabel="Ping interval"
            />
          </Field>
          <div className="flex flex-wrap items-center gap-1.5 pb-0.5">
            {running ? (
              <Button variant="secondary" size="sm" onClick={() => setRunning(false)}>
                <Pause size={13} />
                Pause
              </Button>
            ) : (
              <Button variant="primary" size="sm" onClick={() => setRunning(true)}>
                <Play size={13} />
                Start
              </Button>
            )}
            <Button variant="secondary" size="sm" onClick={clearPing}>
              <Trash2 size={13} />
              Clear
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={exportCsv}
              disabled={samples.length === 0}
            >
              <Download size={13} />
              Export CSV
            </Button>
          </div>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-[var(--border-color)] pt-2.5 text-[11.5px] text-[var(--text-muted)]">
          <span className="mono text-[13px] font-semibold text-[var(--text-primary)]">
            Elapsed {formatElapsed(elapsedMs)}
          </span>
          <span>
            Sent <span className="mono text-[var(--text-primary)]">{stats.sent}</span>
          </span>
          <span>
            Received <span className="mono text-[var(--green)]">{stats.received}</span>
          </span>
          {running ? (
            <span className="inline-flex items-center gap-1.5 text-[var(--accent)]">
              <Loader2 size={12} className="animate-spin" />
              Pinging {target.trim() || '…'}
            </span>
          ) : null}
        </div>
        {error ? <div className="mt-2"><FormError message={error} /></div> : null}
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
        <KpiCard label="Min" value={formatLatency(stats.min)} tone={latencyTone(stats.min)} />
        <KpiCard label="Avg" value={formatLatency(stats.avg)} tone={latencyTone(stats.avg)} />
        <KpiCard label="Max" value={formatLatency(stats.max)} tone={latencyTone(stats.max)} />
        <KpiCard
          label="Jitter"
          value={formatLatency(stats.jitter)}
          tone={latencyTone(stats.jitter)}
        />
        <KpiCard
          label="Loss %"
          value={stats.loss === null ? '—' : `${stats.loss.toFixed(1)}%`}
          tone={lossTone(stats.loss)}
        />
      </div>

      <LatencyGraph samples={samples} />

      <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
        <div className="flex items-center justify-between border-b border-[var(--border-color)] px-3 py-2">
          <span className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
            Recent samples
          </span>
          <span className="mono text-[10.5px] text-[var(--text-muted)]">{samples.length}</span>
        </div>
        {samples.length === 0 ? (
          <p className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
            No samples yet. Press Start to begin a continuous ping.
          </p>
        ) : (
          <div className="max-h-[280px] overflow-y-auto">
            <table className="w-full text-left text-[11.5px]">
              <thead className="sticky top-0 bg-[var(--bg-panel)] text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">
                <tr className="border-b border-[var(--border-color)]">
                  <th className="px-3 py-1.5 font-medium">Seq</th>
                  <th className="px-3 py-1.5 font-medium">Time</th>
                  <th className="px-3 py-1.5 font-medium">RTT</th>
                  <th className="px-3 py-1.5 font-medium">Latency</th>
                  <th className="px-3 py-1.5 font-medium">TTL</th>
                  <th className="px-3 py-1.5 font-medium">Status</th>
                </tr>
              </thead>
              <tbody>
                {[...samples].reverse().map(sample => {
                  const rtt = sample.reachable ? sample.rtt_ms : null
                  const tone = sample.reachable ? latencyTone(rtt) : 'red'
                  const width = rtt === null ? 0 : Math.min(100, (rtt / 150) * 100)
                  return (
                    <tr
                      key={`${sample.seq}-${sample.timestamp_ms}`}
                      className="border-b border-[var(--border-color)]/50 last:border-b-0"
                    >
                      <td className="mono px-3 py-1.5 text-[var(--text-muted)]">{sample.seq}</td>
                      <td className="mono px-3 py-1.5 text-[var(--text-secondary)]">
                        {formatClock(sample.timestamp_ms)}
                      </td>
                      <td className={cn('mono px-3 py-1.5', toneClass(tone))}>
                        {rtt === null ? '*' : `${rtt.toFixed(1)} ms`}
                      </td>
                      <td className="px-3 py-1.5">
                        <div className="h-1.5 w-24 overflow-hidden rounded-full bg-[var(--bg-hover)]">
                          <div
                            className="h-full rounded-full"
                            style={{ width: `${width}%`, background: barColor(tone) }}
                          />
                        </div>
                      </td>
                      <td className="mono px-3 py-1.5 text-[var(--text-secondary)]">
                        {sample.ttl ?? '—'}
                      </td>
                      <td className="px-3 py-1.5">
                        <span
                          className={cn(
                            'inline-flex items-center gap-1',
                            sample.reachable ? 'text-[var(--green)]' : 'text-[var(--red)]',
                          )}
                          title={sample.error ?? undefined}
                        >
                          {sample.reachable ? 'OK' : 'Timeout'}
                        </span>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

function TraceroutePanel({
  target,
  onTargetChange,
}: {
  target: string
  onTargetChange: (value: string) => void
}) {
  const [maxHops, setMaxHops] = useState('15')
  const [result, setResult] = useState<TracerouteResultDto | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const requestRef = useRef(0)

  const runTraceroute = async () => {
    const trimmed = target.trim()
    if (!trimmed) {
      setError('Enter a target hostname or IP address')
      return
    }
    const token = ++requestRef.current
    setLoading(true)
    setError(null)
    try {
      const next = await api.netTraceroute(trimmed, Number(maxHops), 2000)
      if (requestRef.current !== token) return
      setResult(next)
    } catch (cause) {
      if (requestRef.current !== token) return
      setError(cause instanceof Error ? cause.message : String(cause))
      setResult(null)
    } finally {
      if (requestRef.current === token) setLoading(false)
    }
  }

  const exportCsv = () => {
    if (!result) return
    downloadCsv(
      `pylora-traceroute-${safeTargetSlug(result.target)}.csv`,
      tracerouteCsv(result),
    )
  }

  const allRtts = result
    ? result.hops.flatMap(hop => hop.rtt_ms).filter((value): value is number => value !== null)
    : []
  const peakRtt = allRtts.length > 0 ? Math.max(...allRtts) : 0
  const scaleMax = Math.max(20, peakRtt)

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
        <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_140px_auto] md:items-end">
          <Field label="Target" htmlFor="utilities-traceroute-target">
            <input
              id="utilities-traceroute-target"
              value={target}
              onChange={event => onTargetChange(event.target.value)}
              placeholder="example.com or 1.1.1.1"
              className={cn(inputClass, 'mono')}
              spellCheck={false}
              autoComplete="off"
            />
          </Field>
          <Field label="Max hops" htmlFor="utilities-traceroute-hops">
            <Select
              id="utilities-traceroute-hops"
              value={maxHops}
              onValueChange={setMaxHops}
              options={MAX_HOP_OPTIONS}
              ariaLabel="Maximum hops"
            />
          </Field>
          <div className="flex flex-wrap items-center gap-1.5 pb-0.5">
            <Button variant="primary" size="sm" onClick={() => void runTraceroute()} disabled={loading}>
              {loading ? (
                <Loader2 size={13} className="animate-spin" />
              ) : (
                <Network size={13} />
              )}
              Run Traceroute
            </Button>
            <Button variant="secondary" size="sm" onClick={exportCsv} disabled={!result}>
              <Download size={13} />
              Export CSV
            </Button>
          </div>
        </div>
        {error ? <div className="mt-2"><FormError message={error} /></div> : null}
        {result ? (
          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-[var(--border-color)] pt-2.5 text-[11.5px] text-[var(--text-muted)]">
            <span>
              Target <span className="mono text-[var(--text-primary)]">{result.target}</span>
            </span>
            <span>
              Hops <span className="mono text-[var(--text-primary)]">{result.hops.length}</span> /{' '}
              {result.max_hops}
            </span>
            <span>
              Elapsed <span className="mono text-[var(--text-primary)]">{result.elapsed_ms} ms</span>
            </span>
          </div>
        ) : null}
      </div>

      <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
        <div className="flex items-center justify-between border-b border-[var(--border-color)] px-3 py-2">
          <span className="text-[11.5px] font-semibold text-[var(--text-secondary)]">Hops</span>
          {result ? (
            <span className="mono text-[10.5px] text-[var(--text-muted)]">
              {result.hops.length} hop{result.hops.length === 1 ? '' : 's'}
            </span>
          ) : null}
        </div>
        {loading ? (
          <div className="flex items-center justify-center gap-2 px-4 py-10 text-[12px] text-[var(--text-muted)]">
            <Loader2 size={14} className="animate-spin text-[var(--accent)]" />
            Tracing route…
          </div>
        ) : !result ? (
          <p className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
            Run a traceroute to map each hop and its round-trip latency.
          </p>
        ) : result.hops.length === 0 ? (
          <p className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
            No hops were returned for this target.
          </p>
        ) : (
          <div className="max-h-[420px] overflow-y-auto">
            <table className="w-full text-left text-[11.5px]">
              <thead className="sticky top-0 bg-[var(--bg-panel)] text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">
                <tr className="border-b border-[var(--border-color)]">
                  <th className="w-12 px-3 py-1.5 font-medium">Hop</th>
                  <th className="px-3 py-1.5 font-medium">IP / Host</th>
                  <th className="px-3 py-1.5 font-medium">RTTs</th>
                  <th className="px-3 py-1.5 font-medium">Latency</th>
                </tr>
              </thead>
              <tbody>
                {result.hops.map(hop => {
                  const validRtts = hop.rtt_ms.filter(
                    (value): value is number => value !== null,
                  )
                  const avgRtt =
                    validRtts.length > 0
                      ? validRtts.reduce((sum, value) => sum + value, 0) / validRtts.length
                      : null
                  const timedOut = hop.timed_out || validRtts.length === 0
                  const tone = timedOut ? 'red' : latencyTone(avgRtt)
                  const width =
                    avgRtt === null ? 0 : Math.min(100, (avgRtt / scaleMax) * 100)
                  const label = hop.host ?? hop.ip ?? '*'
                  return (
                    <tr
                      key={hop.hop}
                      className="border-b border-[var(--border-color)]/50 last:border-b-0"
                    >
                      <td className="mono px-3 py-1.5 text-[var(--text-muted)]">{hop.hop}</td>
                      <td className="px-3 py-1.5">
                        <div className="mono truncate text-[var(--text-primary)]" title={label}>
                          {label}
                        </div>
                        {hop.host && hop.ip && hop.host !== hop.ip ? (
                          <div className="mono truncate text-[10.5px] text-[var(--text-muted)]">
                            {hop.ip}
                          </div>
                        ) : null}
                      </td>
                      <td className="mono px-3 py-1.5 text-[var(--text-secondary)]">
                        <div className="flex flex-wrap gap-1.5">
                          {hop.rtt_ms.length === 0 ? (
                            <span className="text-[var(--red)]">*</span>
                          ) : (
                            hop.rtt_ms.map((rtt, index) => (
                              <span
                                key={index}
                                className={rtt === null ? 'text-[var(--red)]' : undefined}
                              >
                                {rtt === null ? '*' : `${rtt.toFixed(1)} ms`}
                              </span>
                            ))
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-1.5">
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 w-28 overflow-hidden rounded-full bg-[var(--bg-hover)]">
                            <div
                              className="h-full rounded-full"
                              style={{ width: `${width}%`, background: barColor(tone) }}
                            />
                          </div>
                          {timedOut ? (
                            <Badge tone="red">* timeout</Badge>
                          ) : (
                            <span className={cn('mono text-[11px]', toneClass(tone))}>
                              {avgRtt === null ? '—' : `${avgRtt.toFixed(1)} ms`}
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

function TcpDnsPanel({
  host,
  onHostChange,
}: {
  host: string
  onHostChange: (value: string) => void
}) {
  const [port, setPort] = useState('22')
  const [tcpResult, setTcpResult] = useState<TcpCheckResultDto | null>(null)
  const [tcpLoading, setTcpLoading] = useState(false)
  const [tcpError, setTcpError] = useState<string | null>(null)
  const [dnsResult, setDnsResult] = useState<DnsLookupResultDto | null>(null)
  const [dnsLoading, setDnsLoading] = useState(false)
  const [dnsError, setDnsError] = useState<string | null>(null)
  const tcpRequestRef = useRef(0)
  const dnsRequestRef = useRef(0)

  const parsedPort = Number(port)

  const checkPort = async () => {
    const trimmed = host.trim()
    if (!trimmed) {
      setTcpError('Enter a host name or IP address')
      return
    }
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setTcpError('Port must be an integer between 1 and 65535')
      return
    }
    const token = ++tcpRequestRef.current
    setTcpLoading(true)
    setTcpError(null)
    try {
      const next = await api.netTcpPortCheck(trimmed, parsedPort, 1500)
      if (tcpRequestRef.current !== token) return
      setTcpResult(next)
    } catch (cause) {
      if (tcpRequestRef.current !== token) return
      setTcpError(cause instanceof Error ? cause.message : String(cause))
      setTcpResult(null)
    } finally {
      if (tcpRequestRef.current === token) setTcpLoading(false)
    }
  }

  const lookupDns = async () => {
    const trimmed = host.trim()
    if (!trimmed) {
      setDnsError('Enter a host name to resolve')
      return
    }
    const token = ++dnsRequestRef.current
    setDnsLoading(true)
    setDnsError(null)
    try {
      const next = await api.netDnsLookup(trimmed)
      if (dnsRequestRef.current !== token) return
      setDnsResult(next)
    } catch (cause) {
      if (dnsRequestRef.current !== token) return
      setDnsError(cause instanceof Error ? cause.message : String(cause))
      setDnsResult(null)
    } finally {
      if (dnsRequestRef.current === token) setDnsLoading(false)
    }
  }

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
        <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_130px_auto_auto] md:items-end">
          <Field label="Host" htmlFor="utilities-net-host">
            <input
              id="utilities-net-host"
              value={host}
              onChange={event => onHostChange(event.target.value)}
              placeholder="example.com or 10.0.0.10"
              className={cn(inputClass, 'mono')}
              spellCheck={false}
              autoComplete="off"
            />
          </Field>
          <Field label="Port" htmlFor="utilities-net-port">
            <input
              id="utilities-net-port"
              value={port}
              onChange={event => setPort(event.target.value.replace(/[^\d]/g, ''))}
              inputMode="numeric"
              placeholder="22"
              className={cn(inputClass, 'mono')}
              spellCheck={false}
              autoComplete="off"
            />
          </Field>
          <Button
            variant="primary"
            size="sm"
            onClick={() => void checkPort()}
            disabled={tcpLoading}
          >
            {tcpLoading ? <Loader2 size={13} className="animate-spin" /> : <Network size={13} />}
            Check Port
          </Button>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void lookupDns()}
            disabled={dnsLoading}
          >
            {dnsLoading ? <Loader2 size={13} className="animate-spin" /> : <Globe size={13} />}
            DNS Lookup
          </Button>
        </div>
        <div className="mt-3 border-t border-[var(--border-color)] pt-2.5">
          <p className="mb-1.5 text-[10.5px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Port presets
          </p>
          <div className="flex flex-wrap gap-1.5">
            {PORT_PRESETS.map(preset => {
              const active = parsedPort === preset.port
              return (
                <button
                  key={preset.port}
                  type="button"
                  onClick={() => setPort(String(preset.port))}
                  className={cn(
                    'focus-ring inline-flex h-7 items-center gap-1.5 rounded-md border px-2 text-[11.5px] font-medium transition-colors',
                    active
                      ? 'border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]'
                      : 'border-[var(--border-color)] bg-[var(--bg-canvas)] text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--text-primary)]',
                  )}
                >
                  <span className="mono">{preset.port}</span>
                  {preset.label}
                </button>
              )
            })}
          </div>
        </div>
        {tcpError ? <div className="mt-2"><FormError message={tcpError} /></div> : null}
        {dnsError ? <div className="mt-2"><FormError message={dnsError} /></div> : null}
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
              <Network size={12} className="text-[var(--accent)]" />
              TCP port check
            </span>
            {tcpResult ? (
              <Badge tone={tcpResult.reachable ? 'green' : 'red'}>
                {tcpResult.reachable ? 'Reachable' : 'Unreachable'}
              </Badge>
            ) : null}
          </div>
          {tcpResult ? (
            <div className="mt-3 space-y-2">
              <div className="mono text-[12px] text-[var(--text-primary)]">
                {tcpResult.host}:{tcpResult.port}
              </div>
              <div className="flex items-baseline gap-2">
                <span
                  className={cn(
                    'mono text-[22px] font-semibold',
                    tcpResult.reachable ? 'text-[var(--green)]' : 'text-[var(--red)]',
                  )}
                >
                  {tcpResult.reachable ? 'Open' : 'Closed'}
                </span>
                <span className="mono text-[11.5px] text-[var(--text-muted)]">
                  {tcpResult.rtt_ms === null ? '' : `${tcpResult.rtt_ms.toFixed(1)} ms`}
                </span>
              </div>
              {tcpResult.error ? (
                <p className="text-[11.5px] text-[var(--red)]">{tcpResult.error}</p>
              ) : null}
            </div>
          ) : (
            <p className="mt-3 text-[12px] text-[var(--text-muted)]">
              Choose a port or enter a custom one, then run a TCP connect check.
            </p>
          )}
        </div>

        <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
              <Globe size={12} className="text-[var(--accent)]" />
              DNS lookup
            </span>
            {dnsResult ? (
              <span className="mono text-[10.5px] text-[var(--text-muted)]">
                {dnsResult.elapsed_ms} ms
              </span>
            ) : null}
          </div>
          {dnsResult ? (
            <div className="mt-3 space-y-1.5">
              <p className="mono text-[11.5px] text-[var(--text-muted)]">{dnsResult.host}</p>
              {dnsResult.addresses.length === 0 ? (
                <p className="text-[12px] text-[var(--text-muted)]">No addresses returned.</p>
              ) : (
                <ul className="space-y-1">
                  {dnsResult.addresses.map(address => (
                    <li
                      key={address}
                      className="mono rounded border border-[var(--border-color)] bg-[var(--bg-canvas)] px-2 py-1 text-[12px] text-[var(--text-primary)]"
                    >
                      {address}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : (
            <p className="mt-3 text-[12px] text-[var(--text-muted)]">
              Resolve all IPv4 and IPv6 addresses for the host with the system resolver.
            </p>
          )}
        </div>
      </div>
    </div>
  )
}

export default function UtilitiesView({
  initialTarget,
  onClose,
}: {
  initialTarget?: string
  onClose?: () => void
}) {
  const { showConnectionCatalog } = useWorkspace()
  const [tab, setTab] = useState<UtilitiesTab>('ping')
  const [pingTarget, setPingTarget] = useState(initialTarget ?? '')
  const [tracerouteTarget, setTracerouteTarget] = useState(initialTarget ?? '')
  const [networkHost, setNetworkHost] = useState(initialTarget ?? '')

  useEffect(() => {
    if (initialTarget === undefined) return
    setPingTarget(initialTarget)
    setTracerouteTarget(initialTarget)
    setNetworkHost(initialTarget)
  }, [initialTarget])

  const tabs: { id: UtilitiesTab; label: string; icon: typeof Activity }[] = [
    { id: 'ping', label: 'Continuous Ping', icon: Activity },
    { id: 'traceroute', label: 'Traceroute', icon: Network },
    { id: 'tcp-dns', label: 'TCP & DNS', icon: Globe },
  ]

  return (
    <section className="flex min-w-0 flex-1 flex-col bg-[var(--bg-canvas)]">
      <PaneHeader
        title="Network Utilities"
        icon={<Activity size={15} className="shrink-0 text-[var(--accent)]" />}
        parentLabel="Local"
        onClose={() => {
          if (onClose) onClose()
          else showConnectionCatalog()
        }}
      />
      <div className="flex shrink-0 items-center gap-1 border-b border-[var(--border-color)] px-4">
        {tabs.map(entry => {
          const Icon = entry.icon
          const active = tab === entry.id
          return (
            <button
              key={entry.id}
              type="button"
              onClick={() => setTab(entry.id)}
              aria-current={active ? 'page' : undefined}
              className={cn(
                'focus-ring relative flex h-10 items-center gap-1.5 px-3 text-[12.5px] font-medium transition-colors',
                active
                  ? 'text-[var(--text-primary)]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
              )}
            >
              <Icon
                size={13}
                className={active ? 'text-[var(--accent)]' : undefined}
              />
              {entry.label}
              {active ? (
                <span className="absolute inset-x-2 bottom-0 h-[2px] rounded-full bg-[var(--accent)]" />
              ) : null}
            </button>
          )
        })}
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto p-4">
        <div className="mx-auto max-w-[1050px]">
          {tab === 'ping' ? (
            <ContinuousPingPanel target={pingTarget} onTargetChange={setPingTarget} />
          ) : tab === 'traceroute' ? (
            <TraceroutePanel
              target={tracerouteTarget}
              onTargetChange={setTracerouteTarget}
            />
          ) : (
            <TcpDnsPanel host={networkHost} onHostChange={setNetworkHost} />
          )}
        </div>
      </div>
    </section>
  )
}
