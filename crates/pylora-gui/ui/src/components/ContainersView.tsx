import { Container, Loader2, RefreshCw } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { api } from '@/lib/api'
import type { DiscoveredDto } from '@/lib/types'
import { cn } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { useI18n } from '@/i18n'
import { Badge, Button, FormError, PaneHeader } from '@/components/ui'

type ContainerSource = 'all' | 'docker' | 'podman' | 'kubernetes' | 'wsl'

const SOURCE_FILTERS: { id: ContainerSource; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'docker', label: 'Docker' },
  { id: 'podman', label: 'Podman' },
  { id: 'kubernetes', label: 'Kubernetes' },
  { id: 'wsl', label: 'WSL' },
]

function normalizeSource(source: string): Exclude<ContainerSource, 'all'> {
  const lower = source.toLowerCase()
  if (lower.includes('podman')) return 'podman'
  if (lower.includes('kube') || lower.includes('k8s')) return 'kubernetes'
  if (lower.includes('wsl')) return 'wsl'
  return 'docker'
}

function sourceLabel(source: Exclude<ContainerSource, 'all'>): string {
  if (source === 'kubernetes') return 'Kubernetes'
  if (source === 'wsl') return 'WSL'
  if (source === 'podman') return 'Podman'
  return 'Docker'
}

function sourceTone(source: Exclude<ContainerSource, 'all'>): 'accent' | 'green' | 'amber' | 'neutral' {
  if (source === 'docker') return 'accent'
  if (source === 'podman') return 'green'
  if (source === 'kubernetes') return 'amber'
  return 'neutral'
}

export default function ContainersView() {
  const { showConnectionCatalog } = useWorkspace()
  const { t } = useI18n()
  const [containers, setContainers] = useState<DiscoveredDto[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [filter, setFilter] = useState<ContainerSource>('all')
  const [refreshKey, setRefreshKey] = useState(0)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setLoadError(null)
    api
      .listDiscoveredContainers()
      .then(list => {
        if (cancelled) return
        setContainers(list)
        setLoading(false)
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setLoadError(cause instanceof Error ? cause.message : String(cause))
        setContainers([])
        setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [refreshKey])

  const refresh = useCallback(() => {
    setRefreshKey(key => key + 1)
  }, [])

  const counts = containers.reduce<Record<Exclude<ContainerSource, 'all'>, number>>(
    (acc, row) => {
      const source = normalizeSource(row.source)
      acc[source] += 1
      return acc
    },
    { docker: 0, podman: 0, kubernetes: 0, wsl: 0 },
  )

  const visible = containers.filter(
    row => filter === 'all' || normalizeSource(row.source) === filter,
  )

  return (
    <section className="flex min-w-0 flex-1 flex-col bg-[var(--bg-canvas)]">
      <PaneHeader
        title={t('nav.containers')}
        icon={<Container size={15} className="shrink-0 text-[var(--accent)]" />}
        badge={
          <span className="mono shrink-0 rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-1.5 py-px text-[10.5px] text-[var(--text-muted)]">
            {containers.length}
          </span>
        }
        parentLabel="Local"
        onClose={showConnectionCatalog}
        actions={
          <Button variant="secondary" size="xs" onClick={refresh} disabled={loading}>
            <RefreshCw size={12} className={loading ? 'animate-spin' : undefined} />
            Refresh
          </Button>
        }
      />

      <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-[var(--border-color)] px-4 py-2.5">
        {SOURCE_FILTERS.map(entry => {
          const active = filter === entry.id
          const count = entry.id === 'all' ? containers.length : counts[entry.id]
          return (
            <button
              key={entry.id}
              type="button"
              onClick={() => setFilter(entry.id)}
              aria-pressed={active}
              className={cn(
                'focus-ring inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-[11.5px] font-medium transition-colors',
                active
                  ? 'border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]'
                  : 'border-[var(--border-color)] bg-[var(--bg-canvas)] text-[var(--text-muted)] hover:border-[var(--accent-border)] hover:text-[var(--text-primary)]',
              )}
            >
              {entry.label}
              <span className="mono text-[10px] opacity-75">{count}</span>
            </button>
          )
        })}
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto p-4">
        <div className="mx-auto max-w-[920px] space-y-3">
          <p className="text-[12px] leading-relaxed text-[var(--text-muted)]">
            Discovered Docker, Podman, Kubernetes and WSL targets on this machine. Local discovery
            only — nothing leaves this host.
          </p>

          {loadError ? (
            <FormError message={`Could not list containers: ${loadError}`} />
          ) : null}

          {loading && containers.length === 0 ? (
            <div className="flex items-center justify-center gap-2 rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] px-4 py-10 text-[12px] text-[var(--text-muted)]">
              <Loader2 size={14} className="animate-spin text-[var(--accent)]" />
              {t('common.loading')}
            </div>
          ) : containers.length === 0 && !loadError ? (
            <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-[var(--border-color)] bg-[var(--bg-panel)] px-6 py-12 text-center">
              <Container size={22} className="text-[var(--text-muted)]" />
              <p className="text-[13px] font-semibold">No containers or WSL distros found</p>
              <p className="max-w-sm text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                Install Docker, Podman or WSL and start a container or distribution, then refresh.
              </p>
              <Button
                variant="secondary"
                size="xs"
                className="mt-1"
                onClick={refresh}
                disabled={loading}
              >
                <RefreshCw size={12} className={loading ? 'animate-spin' : undefined} />
                Refresh
              </Button>
            </div>
          ) : visible.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-[var(--border-color)] bg-[var(--bg-panel)] px-6 py-12 text-center">
              <Container size={22} className="text-[var(--text-muted)]" />
              <p className="text-[13px] font-semibold">
                No {SOURCE_FILTERS.find(entry => entry.id === filter)?.label ?? ''} targets found
              </p>
              <p className="max-w-sm text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                Switch the source filter or refresh discovery.
              </p>
              <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
                <Button variant="secondary" size="xs" onClick={() => setFilter('all')}>
                  Show all targets
                </Button>
                <Button variant="secondary" size="xs" onClick={refresh} disabled={loading}>
                  <RefreshCw size={12} className={loading ? 'animate-spin' : undefined} />
                  Refresh
                </Button>
              </div>
            </div>
          ) : (
            visible.map(row => {
              const source = normalizeSource(row.source)
              return (
                <article
                  key={`${row.index}-${source}-${row.name}`}
                  className="flex flex-wrap items-center gap-3 rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] px-4 py-3"
                >
                  <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]">
                    <Container size={16} />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <span className="truncate text-[13px] font-semibold" title={row.name}>
                        {row.name}
                      </span>
                      <Badge tone={sourceTone(source)}>{sourceLabel(source)}</Badge>
                    </div>
                    <p className="mono mt-0.5 truncate text-[11.5px] text-[var(--text-muted)]">
                      {row.username ? `${row.username}@` : ''}
                      {row.host}:{row.port}
                      {row.identityFile ? ` · ${row.identityFile}` : ''}
                    </p>
                  </div>
                </article>
              )
            })
          )}
        </div>
      </div>
    </section>
  )
}
