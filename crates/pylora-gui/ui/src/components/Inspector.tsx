import * as Tabs from '@radix-ui/react-tabs'
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  CircleDot,
  ClipboardCopy,
  ExternalLink,
  FileTerminal,
  FileText,
  GitBranch,
  GitCommitHorizontal,
  History,
  KeyRound,
  Loader2,
  Lock,
  Monitor,
  MonitorPlay,
  Pencil,
  Play,
  Radar,
  RefreshCcw,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Undo2,
} from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { api } from '@/lib/api'
import type { ConnectionDto, SessionDto } from '@/lib/types'
import {
  basename,
  cn,
  formatBytes,
  formatDuration,
  formatIsoTimestamp,
  formatTimestamp,
  protocolTint,
} from '@/lib/utils'
import { useWorkspace, type InspectorTabId } from '@/lib/workspace'
import {
  Badge,
  Button,
  IconButton,
  KeyValueRow,
  Select,
  Tooltip,
  inputClass,
} from '@/components/ui'

function ProtocolIcon({ protocol, size = 15 }: { protocol: string; size?: number }) {
  if (protocol === 'RDP') return <Monitor size={size} />
  if (protocol === 'VNC') return <MonitorPlay size={size} />
  return <Terminal size={size} />
}

const TAB_LABELS: { id: InspectorTabId; label: string }[] = [
  { id: 'details', label: 'Details' },
  { id: 'git', label: 'Git' },
  { id: 'logs', label: 'Logs' },
]

export default function Inspector({ width }: { width: number }) {
  const {
    snapshot,
    run,
    notify,
    openConnectionEditor,
    openInspectorTab,
    openVaultModal,
    inspectorTab,
    confirm,
  } = useWorkspace()
  const inspector = snapshot.inspector
  const selected = snapshot.connections.find(
    connection => connection.id === snapshot.selection.connectionId,
  )
  const discovered =
    snapshot.selection.showDiscoveredFolder && snapshot.selection.discoveredIndex !== null
      ? snapshot.discovered.find(host => host.index === snapshot.selection.discoveredIndex)
      : undefined
  const inspectedRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    // Git history in the inspector is always the selected connection's history;
    // the vault-wide view lives in its own modal.
    if (selected && snapshot.inspector.gitScope !== 'selected-connection') {
      void run(api.gitSetScope('selected-connection'))
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected?.id])

  useEffect(() => {
    // A commit expands inline right under its row; bring the patch into view
    // instead of leaving it below the fold.
    if (!inspector.inspectedCommitHash) return
    inspectedRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  }, [inspector.inspectedCommitHash])

  const probing = snapshot.probingConnectionId !== null && snapshot.probingConnectionId === selected?.id

  const tabBadge = (tab: InspectorTabId): number | null => {
    if (tab === 'git') return inspector.gitCommits.length || null
    if (tab === 'logs') return inspector.sessions.length || null
    return null
  }

  const header = () => {
    if (selected) {
      return (
        <div className="flex items-start justify-between gap-3 border-b border-[var(--border-color)] px-4 py-3">
          <div className="min-w-0">
            <div className="flex min-w-0 items-center gap-2">
              <span
                className={cn(
                  'flex h-6 w-6 shrink-0 items-center justify-center rounded border',
                  protocolTint(selected.protocol),
                )}
              >
                <ProtocolIcon protocol={selected.protocol} size={13} />
              </span>
              <h2 className="truncate text-[13px] font-semibold tracking-tight" title={selected.name}>
                {selected.name}
              </h2>
            </div>
            <div className="mt-1 flex min-w-0 items-center gap-1.5">
              <Badge
                tone={
                  selected.protocol === 'SSH'
                    ? 'accent'
                    : selected.protocol === 'RDP'
                      ? 'amber'
                      : 'green'
                }
              >
                {selected.protocol}
              </Badge>
              <p className="mono truncate text-[11.5px] text-[var(--text-muted)]">
                {selected.host}:{selected.port} · {selected.folderPath}
              </p>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              variant="primary"
              size="xs"
              onClick={() => {
                void run(api.launchConnection(selected.id))
              }}
            >
              <Play size={12} />
              Launch
            </Button>
            <Tooltip
              label={
                snapshot.activeVault.locked ? 'Unlock the vault to edit' : 'Edit connection'
              }
            >
              <IconButton
                size="xs"
                label="Edit connection"
                disabled={snapshot.activeVault.locked}
                onClick={() => openConnectionEditor(selected)}
              >
                <Pencil size={13} />
              </IconButton>
            </Tooltip>
          </div>
        </div>
      )
    }
    if (discovered) {
      return (
        <div className="flex items-start justify-between gap-3 border-b border-[var(--border-color)] px-4 py-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="flex h-6 w-6 items-center justify-center rounded border border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]">
                <Radar size={13} />
              </span>
              <h2 className="truncate text-[13px] font-semibold">{discovered.name}</h2>
            </div>
            <div className="mt-1 flex min-w-0 items-center gap-1.5">
              <Badge tone="accent">Discovered</Badge>
              <p className="mono truncate text-[11.5px] text-[var(--text-muted)]">
                {discovered.host}:{discovered.port} · {discovered.source}
              </p>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              variant="secondary"
              size="xs"
              onClick={() => {
                void run(api.importDiscovered(discovered.index))
              }}
            >
              <ArrowDownToLine size={12} />
              Import
            </Button>
            <Button
              variant="primary"
              size="xs"
              onClick={() => {
                void run(api.launchDiscovered(discovered.index))
              }}
            >
              <Play size={12} />
              Launch
            </Button>
          </div>
        </div>
      )
    }
    return (
      <div className="border-b border-[var(--border-color)] px-4 py-3">
        <h2 className="text-[13px] font-semibold">Inspector</h2>
        <p className="mt-0.5 text-[11.5px] text-[var(--text-muted)]">
          Select a connection to inspect its resolved launch spec.
        </p>
      </div>
    )
  }

  const body = () => {
    if (!selected) {
      if (discovered) {
        return (
          <div className="space-y-3 overflow-y-auto p-3">
            <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
              <KeyValueRow label="Host" mono>
                {discovered.host}
              </KeyValueRow>
              <KeyValueRow label="Port" mono>
                {discovered.port}
              </KeyValueRow>
              <KeyValueRow label="User" mono>
                {discovered.username ?? '—'}
              </KeyValueRow>
              <KeyValueRow label="Source" mono>
                {discovered.source}
              </KeyValueRow>
            </div>
            <div className="rounded-lg border border-[var(--amber-border)] bg-[var(--amber-tint)] p-3 text-[11.5px] leading-relaxed text-[var(--amber)]">
              This host lives in your SSH config, not in the vault. Importing creates a canonical
              JSON connection with an audit trail; launching hands it straight to your terminal.
            </div>
          </div>
        )
      }
      return (
        <div className="flex h-full flex-col items-center justify-center gap-2 px-6 text-center">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-[var(--bg-surface)] text-[var(--text-muted)]">
            <Terminal size={19} />
          </span>
          <p className="text-[12.5px] font-medium">Nothing selected</p>
          <p className="max-w-[220px] text-[11.5px] leading-relaxed text-[var(--text-muted)]">
            Pick a row in the table to see host details, Git history and session logs.
          </p>
        </div>
      )
    }

    return (
      <Tabs.Root
        value={inspectorTab}
        onValueChange={value => openInspectorTab(value as InspectorTabId)}
        className="flex min-h-0 flex-1 flex-col"
      >
        <Tabs.List className="flex h-10 shrink-0 items-end gap-1 border-b border-[var(--border-color)] px-3">
          {TAB_LABELS.map(tab => {
            const count = tabBadge(tab.id)
            const active = inspectorTab === tab.id
            return (
              <Tabs.Trigger
                key={tab.id}
                value={tab.id}
                className={cn(
                  'focus-ring relative flex h-9 items-center gap-1.5 rounded-t px-2.5 text-[12.5px] font-medium transition-colors',
                  active
                    ? 'text-[var(--text-primary)]'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
                )}
              >
                {tab.label}
                {count !== null ? (
                  <span
                    className={cn(
                      'mono rounded px-1 text-[10.5px]',
                      active
                        ? 'bg-[var(--accent-tint)] text-[var(--accent)]'
                        : 'bg-[var(--bg-hover)] text-[var(--text-muted)]',
                    )}
                  >
                    {count}
                  </span>
                ) : null}
                {active ? (
                  <span className="absolute inset-x-1.5 bottom-0 h-[2px] rounded-full bg-[var(--accent)]" />
                ) : null}
              </Tabs.Trigger>
            )
          })}
        </Tabs.List>

        <div className="min-h-0 flex-1 overflow-y-auto">
          <Tabs.Content value="details" className="space-y-3 p-3">
            <DetailsTab
              connection={selected}
              locked={snapshot.activeVault.locked}
              probing={probing}
              identityOptions={snapshot.identities.personalIdentities.map(identity => ({
                value: identity.id,
                label: identity.name,
              }))}
              boundToSharedVaultIdentity={snapshot.identities.vaultIdentities.some(
                i => i.id === selected.identityId,
              )}
              onApproveSecret={() => {
                const pendingRef = selected.pendingSecretRef
                const pendingHost = selected.pendingSecretHost
                if (!pendingRef || !pendingHost) return
                confirm({
                  title: 'Approve secret for this host?',
                  description: `This shared-vault connection references ${pendingRef} for host ${pendingHost}. Approve it once on this machine so Pylora may resolve that exact secret for that exact host; the approval is stored owner-only outside Git and never sends the secret value anywhere.`,
                  confirmLabel: 'Approve',
                  action: async () => {
                    await run(api.approveSecretHost(selected.id, pendingRef, pendingHost))
                  },
                })
              }}
              onSaveLocalOverride={(username, identityId) => {
                void run(
                  api.saveLocalOverride(selected.id, username || null, identityId || null),
                )
              }}
              onClearLocalOverride={() => {
                void run(api.clearLocalOverride(selected.id))
              }}
              onProbe={() => {
                void run(api.probeSshCiphers(selected.id))
              }}
              onCopy={() => {
                if (navigator.clipboard) {
                  void navigator.clipboard
                    .writeText(selected.launchPreview)
                    .then(() => notify('Launch preview copied', 'success'))
                    .catch(() => notify('Could not access the clipboard', 'error'))
                }
              }}
            />
          </Tabs.Content>

          <Tabs.Content value="git" className="space-y-3 p-3">
            <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2">
                  <GitBranch size={14} className="text-[var(--accent)]" />
                  <span className="mono text-[12px]">{snapshot.activeVault.branch}</span>
                  <span className="text-[var(--text-muted)]">·</span>
                  <span className="truncate text-[11.5px] text-[var(--text-muted)]">
                    {snapshot.activeVault.workingTreeSummary}
                  </span>
                </div>
                <span
                  className={cn(
                    'h-1.5 w-1.5 rounded-full',
                    snapshot.activeVault.workingTreeSummary === 'Working tree clean'
                      ? 'bg-[var(--green)]'
                      : 'bg-[var(--amber)]',
                  )}
                />
              </div>
              <p className="mono mt-1.5 truncate text-[11.5px] text-[var(--text-muted)]" title={snapshot.activeVault.gitRemote}>
                {snapshot.activeVault.gitRemote}
              </p>
              <div className="mt-3 flex flex-wrap items-center gap-1.5">
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => {
                    void run(api.gitSyncNow())
                  }}
                >
                  <RefreshCcw size={12} />
                  Sync
                </Button>
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => {
                    void run(api.gitPull())
                  }}
                >
                  <ArrowDownToLine size={12} />
                  Pull
                </Button>
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => {
                    void run(api.gitPush())
                  }}
                >
                  <ArrowUpFromLine size={12} />
                  Push
                </Button>
                {snapshot.activeVault.workingTreeSummary !== 'Working tree clean' ? (
                  <Button
                    variant="primary"
                    size="xs"
                    onClick={() => {
                      void run(api.gitCommitAll(null))
                    }}
                  >
                    <GitCommitHorizontal size={12} />
                    Commit
                  </Button>
                ) : null}
                <Button
                  variant="ghost"
                  size="xs"
                  onClick={() => {
                    void run(api.gitRefresh())
                  }}
                >
                  <RefreshCw size={12} />
                  Refresh
                </Button>
              </div>
            </div>

            <div className="flex items-center justify-between gap-2 rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] px-3 py-2">
              <span className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                History for this connection
              </span>
              <button
                type="button"
                onClick={() => openVaultModal('vault-git')}
                className="focus-ring rounded text-[11.5px] font-medium text-[var(--accent)] hover:underline"
              >
                Entire vault…
              </button>
            </div>

            <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
              {inspector.gitCommits.length > 0 ? (
                inspector.gitCommits.map(commit => {
                  const expanded = inspector.inspectedCommitHash === commit.hash
                  return (
                    <div
                      key={commit.hash}
                      className="border-b border-[var(--border-color)]/60 last:border-b-0"
                    >
                      <button
                        type="button"
                        onClick={() => {
                          void run(api.gitInspectCommit(commit.hash))
                        }}
                        aria-expanded={expanded}
                        className={cn(
                          'flex w-full items-start gap-2.5 px-3 py-2 text-left transition-colors',
                          expanded ? 'bg-[var(--accent-tint)]' : 'hover:bg-[var(--bg-hover)]',
                        )}
                      >
                        <GitCommitHorizontal
                          size={14}
                          className={cn(
                            'mt-0.5 shrink-0',
                            expanded ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]',
                          )}
                        />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-[13px] font-medium text-[var(--text-primary)]">
                            {commit.subject}
                          </span>
                          <span className="mt-0.5 flex items-center gap-1.5 text-[11.5px] text-[var(--text-muted)]">
                            <span className="mono">{commit.shortHash}</span>
                            <span>·</span>
                            <span className="truncate">{commit.author}</span>
                            <span>·</span>
                            <span className="shrink-0">
                              {formatIsoTimestamp(commit.timestamp)}
                            </span>
                          </span>
                        </span>
                      </button>
                      {expanded ? (
                        <div
                          ref={inspectedRef}
                          className="border-t border-[var(--border-color)] bg-[var(--bg-canvas)]"
                        >
                          <div className="flex items-center justify-between border-b border-[var(--border-color)] px-3 py-1.5">
                            <span className="mono text-[11.5px] text-[var(--text-muted)]">
                              {commit.shortHash} · changes to this connection
                            </span>
                            <Button
                              variant="ghost"
                              size="xs"
                              className="text-[var(--red)] hover:bg-[var(--red-tint)]"
                              onClick={() =>
                                confirm({
                                  title: 'Revert this commit?',
                                  description:
                                    'Pylora creates a new commit that inverts the patch. History is never rewritten, so the revert stays auditable.',
                                  confirmLabel: 'Revert commit',
                                  tone: 'danger',
                                  action: async () => {
                                    await run(api.gitRevertCommit(commit.hash))
                                  },
                                })
                              }
                            >
                              <Undo2 size={12} />
                              Revert
                            </Button>
                          </div>
                          {inspector.inspectedDiff.length > 0 ? (
                            <div className="max-h-[300px] overflow-auto">
                              {inspector.inspectedDiff.map((line, index) => (
                                <div
                                  key={`${index}-${line.slice(0, 12)}`}
                                  className={cn(
                                    'mono whitespace-pre px-3 text-[11.5px] leading-[1.55]',
                                    line.startsWith('+++') || line.startsWith('---')
                                      ? 'text-[var(--text-muted)]'
                                      : line.startsWith('+')
                                        ? 'bg-[var(--green-tint)] text-[var(--green)]'
                                        : line.startsWith('-')
                                          ? 'bg-[var(--red-tint)] text-[var(--red)]'
                                          : line.startsWith('@@')
                                            ? 'text-[var(--accent)]'
                                            : line.startsWith('diff --git')
                                              ? 'font-semibold text-[var(--text-primary)]'
                                              : 'text-[var(--text-muted)]',
                                  )}
                                >
                                  {line || ' '}
                                </div>
                              ))}
                            </div>
                          ) : (
                            <p className="px-3 py-2.5 text-[11.5px] text-[var(--text-muted)]">
                              This commit did not change this connection's file.
                            </p>
                          )}
                        </div>
                      ) : null}
                    </div>
                  )
                })
              ) : (
                <p className="px-3 py-4 text-[11.5px] text-[var(--text-muted)]">
                  No commits touched this connection yet. The vault-wide history is in the
                  vault's Git History modal.
                </p>
              )}
            </div>
          </Tabs.Content>

          <Tabs.Content value="logs" className="space-y-3 p-3">
            <LogsTab
              key={selected.id}
              logDir={inspector.logDir}
              layout={inspector.logLayout}
              sessions={inspector.sessions}
              onOpenFolder={() => {
                void run(api.openLogsFolder())
              }}
              onOpen={(sessionId, artifact) => {
                void run(api.openSessionLog(sessionId, artifact))
              }}
            />
          </Tabs.Content>
        </div>
      </Tabs.Root>
    )
  }

  return (
    <aside
      className="flex min-h-0 shrink-0 flex-col border-l border-[var(--border-color)] bg-[var(--bg-panel)]"
      style={{ width }}
    >
      {header()}
      {body()}
    </aside>
  )
}

function DetailsTab({
  connection,
  locked,
  probing,
  identityOptions,
  boundToSharedVaultIdentity,
  onApproveSecret,
  onSaveLocalOverride,
  onClearLocalOverride,
  onProbe,
  onCopy,
}: {
  connection: ConnectionDto
  locked: boolean
  probing: boolean
  identityOptions: { value: string; label: string }[]
  boundToSharedVaultIdentity: boolean
  onApproveSecret: () => void
  onSaveLocalOverride: (username: string, identityId: string | null) => void
  onClearLocalOverride: () => void
  onProbe: () => void
  onCopy: () => void
}) {
  const [overrideUsername, setOverrideUsername] = useState(
    connection.localOverrideUsername ?? '',
  )
  const [overrideIdentityId, setOverrideIdentityId] = useState(
    connection.localOverrideIdentityId ?? '',
  )

  useEffect(() => {
    setOverrideUsername(connection.localOverrideUsername ?? '')
    setOverrideIdentityId(connection.localOverrideIdentityId ?? '')
  }, [connection.id, connection.localOverrideUsername, connection.localOverrideIdentityId])
  const showLocalOverride =
    connection.hasLocalOverride ||
    Boolean(connection.localOverrideUsername) ||
    Boolean(connection.localOverrideIdentityId)
  const tierTone =
    connection.sshCipherTier?.includes('CNSA') || connection.sshCipherTier?.includes('Hybrid')
      ? 'green'
      : connection.sshCipherTier
        ? 'amber'
        : 'neutral'
  return (
    <>
      {locked ? (
        <div className="flex items-center gap-2 rounded-lg border border-[var(--amber-border)] bg-[var(--amber-tint)] px-3 py-2 text-[11.5px] text-[var(--amber)]">
          <Lock size={13} />
          Vault locked — sensitive fields are masked.
        </div>
      ) : null}
      {!locked &&
      connection.secretApprovalRequired &&
      connection.pendingSecretRef &&
      connection.pendingSecretHost ? (
        <div className="rounded-lg border border-[var(--amber-border)] bg-[var(--amber-tint)] p-3 text-[11.5px] leading-relaxed text-[var(--amber)]">
          <div className="flex items-start gap-2">
            <ShieldCheck size={13} className="mt-px shrink-0" />
            <span>
              This shared-vault connection references{' '}
              <span className="mono">{connection.pendingSecretRef}</span> for host{' '}
              <span className="mono">{connection.pendingSecretHost}</span> and requires one-time
              local approval (stored owner-only outside Git) before launch.
            </span>
          </div>
          <Button
            variant="primary"
            size="xs"
            className="mt-2"
            onClick={onApproveSecret}
          >
            Approve secret for host
          </Button>
        </div>
      ) : null}
      <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
        <KeyValueRow label="Host" mono>
          {connection.host}
        </KeyValueRow>
        <KeyValueRow label="Port" mono>
          {connection.port}
        </KeyValueRow>
        <KeyValueRow label="Username" mono>
          {connection.username ?? '—'}
        </KeyValueRow>
        <KeyValueRow label="Resolved user" mono>
          <span className="inline-flex items-center gap-1.5">
            {connection.resolvedUsername ?? '—'}
            {showLocalOverride ? (
              <span className="h-1.5 w-1.5 rounded-full bg-[var(--green)]" title="Local override active" />
            ) : null}
          </span>
        </KeyValueRow>
        <KeyValueRow label="Auth method">
          <Badge>{connection.authMethodLabel}</Badge>
        </KeyValueRow>
        <KeyValueRow label="Identity">
          <span className="inline-flex items-center gap-1.5">
            <KeyRound size={11} className="text-[var(--text-muted)]" />
            {connection.identityName ?? '—'}
          </span>
        </KeyValueRow>
        <KeyValueRow label="Secret ref" mono>
          {connection.secretRef ? (
            <span className="inline-flex max-w-full items-center gap-1.5 text-[var(--amber)]" title="Reference only — the secret value never crosses IPC">
              <ShieldCheck size={11} className="shrink-0" />
              <span className="truncate">{connection.secretRef}</span>
            </span>
          ) : (
            '—'
          )}
        </KeyValueRow>
        <KeyValueRow label="Identity file" mono>
          {connection.identityFile ?? '—'}
        </KeyValueRow>
        <KeyValueRow label="SSH cipher tier">
          <span className="inline-flex items-center gap-1.5">
            {probing ? (
              <Loader2 size={12} className="animate-spin text-[var(--accent)]" />
            ) : connection.sshCipherTier ? (
              <Badge tone={tierTone}>{connection.sshCipherTier}</Badge>
            ) : (
              <span className="text-[var(--text-muted)]">Not probed</span>
            )}
            {connection.protocol === 'SSH' ? (
              <button
                type="button"
                onClick={onProbe}
                disabled={probing}
                className="focus-ring rounded px-1 text-[11.5px] font-medium text-[var(--accent)] hover:underline disabled:opacity-50"
              >
                Probe
              </button>
            ) : null}
          </span>
        </KeyValueRow>
        <KeyValueRow label="Logging">
          <Badge tone={connection.loggingEnabled ? 'green' : 'neutral'}>
            {connection.loggingEnabled ? 'Enabled' : 'Off'}
          </Badge>
        </KeyValueRow>
        <KeyValueRow label="Folder" mono>
          {connection.folderPath}
        </KeyValueRow>
      </div>

      {!locked ? (
        <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
          <div className="border-b border-[var(--border-color)] px-3 py-2">
            <span className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
              <Lock size={12} />
              Local override (private · never pushed to Git)
            </span>
          </div>
          <div className="space-y-2 p-3">
            <input
              className={inputClass}
              value={overrideUsername}
              onChange={event => setOverrideUsername(event.target.value)}
              placeholder="Local username override"
              aria-label="Local username override"
            />
            {boundToSharedVaultIdentity ? (
              <Select
                value={overrideIdentityId}
                onValueChange={setOverrideIdentityId}
                options={[{ value: '', label: 'No linked identity' }, ...identityOptions]}
                placeholder="No linked identity"
                ariaLabel="Local identity override"
              />
            ) : (
              <p className="text-[11.5px] text-[var(--text-muted)]">
                Identity linking is available when this connection is bound to a shared vault
                identity.
              </p>
            )}
            <div className="flex items-center gap-1.5">
              <Button
                variant="primary"
                size="xs"
                onClick={() =>
                  onSaveLocalOverride(
                    overrideUsername,
                    boundToSharedVaultIdentity ? overrideIdentityId : null,
                  )
                }
              >
                Save override
              </Button>
              {showLocalOverride ? (
                <Button variant="ghost" size="xs" onClick={onClearLocalOverride}>
                  Clear
                </Button>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}

      <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
        <div className="flex items-center justify-between border-b border-[var(--border-color)] px-3 py-2">
          <span className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
            <Terminal size={12} />
            Launch command preview
          </span>
          <Button variant="ghost" size="xs" onClick={onCopy} title="Copy launch preview">
            <ClipboardCopy size={12} />
            Copy
          </Button>
        </div>
        <pre className="mono whitespace-pre-wrap break-all px-3 py-2.5 text-[11.5px] leading-relaxed text-[var(--text-primary)]">
          {connection.launchPreview}
        </pre>
        <p className="border-t border-[var(--border-color)] px-3 py-1.5 text-[11px] text-[var(--text-muted)]">
          Argument-only argv. Passwords reach the client over stdin / askpass, never argv.
        </p>
      </div>
    </>
  )
}

function LogsTab({
  logDir,
  layout,
  sessions,
  onOpenFolder,
  onOpen,
}: {
  logDir: string
  layout: string
  sessions: SessionDto[]
  onOpenFolder: () => void
  onOpen: (sessionId: string, artifact: 'log' | 'raw' | 'cast') => void
}) {
  return (
    <>
      <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
        <div className="flex items-center justify-between gap-2">
          <span className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
            <FileTerminal size={12} />
            Log directory
          </span>
          <Badge tone="green">0600 · outside Git vaults</Badge>
        </div>
        <p className="mono mt-2 break-all text-[11.5px] leading-relaxed text-[var(--text-primary)]">
          {logDir}
        </p>
        <div className="mt-2 flex items-center justify-between gap-2">
          <span className="text-[11.5px] text-[var(--text-muted)]">Layout: {layout}</span>
          <Button variant="secondary" size="xs" onClick={onOpenFolder}>
            <ExternalLink size={12} />
            Open folder
          </Button>
        </div>
      </div>

      <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
        <div className="flex items-center justify-between gap-2 border-b border-[var(--border-color)] px-3 py-2">
          <span className="text-[11.5px] font-semibold text-[var(--text-secondary)]">Session recordings</span>
          <span className="mono text-[11px] text-[var(--text-muted)]">{sessions.length}</span>
        </div>
        {sessions.length > 0 ? (
          sessions.map(session => (
            <div
              key={session.id}
              className="border-b border-[var(--border-color)]/60 px-3 py-2 last:border-b-0"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="truncate text-[13px] font-medium">{session.connectionName}</p>
                  <p className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11.5px] text-[var(--text-muted)]">
                    <span>{formatTimestamp(session.startedAt)}</span>
                    <span>·</span>
                    <span>{formatDuration(session.durationMs)}</span>
                    <span>·</span>
                    <span className="mono">{formatBytes(session.sizeBytes)}</span>
                  </p>
                </div>
                <Badge tone={session.exitCode === 0 ? 'green' : session.exitCode === null ? 'neutral' : 'red'}>
                  {session.exitCode === null ? 'n/a' : `exit ${session.exitCode}`}
                </Badge>
              </div>
              <div className="mt-1.5 flex items-center gap-1">
                {(
                  [
                    ['log', session.logPath, FileText],
                    ['raw', session.rawPath, FileTerminal],
                    ['cast', session.castPath, CircleDot],
                  ] as const
                ).map(([label, path, Icon]) => (
                  <button
                    key={label}
                    type="button"
                    disabled={!path}
                    onClick={() => {
                      if (path) onOpen(session.id, label)
                    }}
                    title={path ?? `No .${label} artifact`}
                    className={cn(
                      'focus-ring mono inline-flex h-6 items-center gap-1 rounded border px-1.5 text-[11px] transition-colors',
                      path
                        ? 'border-[var(--border-color)] text-[var(--text-primary)] hover:border-[var(--accent-border)] hover:bg-[var(--bg-hover)]'
                        : 'cursor-not-allowed border-transparent text-[var(--text-muted)] opacity-40',
                    )}
                  >
                    <Icon size={10} />.{label}
                  </button>
                ))}
                <span className="mono ml-auto max-w-[130px] truncate text-[10.5px] text-[var(--text-muted)]">
                  {basename(session.logPath ?? session.rawPath ?? session.id)}
                </span>
              </div>
            </div>
          ))
        ) : (
          <div className="px-3 py-5 text-center">
            <p className="text-[13px] font-semibold">No sessions for this connection</p>
            <p className="mt-1 text-[11.5px] text-[var(--text-muted)]">
              Launch this connection with logging enabled; the raw PTY stream and clean transcript
              land in the log directory. Every vault recording is in the vault's Session Logs modal.
            </p>
          </div>
        )}
      </div>

      <p className="px-1 text-[11px] leading-relaxed text-[var(--text-muted)]">
        <History size={10} className="mr-1 inline" />
        Logs are written with owner-only permissions outside every vault, so a transcript can never
        be committed to a shared repository.
      </p>
    </>
  )
}
