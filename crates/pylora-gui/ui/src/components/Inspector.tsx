import { DropdownMenu, Tabs } from '@/components/primitives'
import {
  Activity,
  ArrowDownToLine,
  ArrowUpFromLine,
  Check,
  ChevronDown,
  CircleDot,
  ClipboardCopy,
  ExternalLink,
  Eye,
  FileTerminal,
  FileText,
  FolderOpen,
  FolderUp,
  GitBranch,
  GitCommitHorizontal,
  History,
  KeyRound,
  Loader2,
  Lock,
  Monitor,
  MonitorPlay,
  Network,
  Pencil,
  Play,
  Plus,
  Radar,
  RefreshCcw,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  Undo2,
  Usb,
  X,
  Zap,
} from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { api } from '@/lib/api'
import type { ConnectionDto, LogSearchMatchDto, SessionDto } from '@/lib/types'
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
  Field,
  IconButton,
  inputClass,
  KeyValueRow,
  menuContentClass,
  menuItemClass,
  Tooltip,
} from '@/components/ui'

function ProtocolIcon({ protocol, size = 15 }: { protocol: string; size?: number }) {
  if (protocol === 'RDP') return <Monitor size={size} />
  if (protocol === 'VNC') return <MonitorPlay size={size} />
  if (protocol === 'Serial') return <Usb size={size} />
  return <Terminal size={size} />
}

const TEMPLATE_VARIABLE_RE = /\{\{\s*(?:var\.)?([\w.-]+)\s*\}\}/g

function templateVariables(connection: ConnectionDto): string[] {
  const fields = [
    connection.host,
    connection.username ?? '',
    connection.jumpHost ?? '',
    connection.identityFile ?? '',
    connection.proxyCommand ?? '',
    connection.initScript ?? '',
    connection.serialConfig?.device ?? '',
  ]
  const names = new Set<string>()
  for (const field of fields) {
    for (const match of field.matchAll(TEMPLATE_VARIABLE_RE)) {
      names.add(match[1])
    }
  }
  return [...names]
}

function sshSecurityLabel(tier: string | null): { label: string; tone: 'green' | 'amber' | 'neutral' } {
  if (!tier) return { label: 'Not checked', tone: 'neutral' }
  const lower = tier.toLowerCase()
  if (
    lower.includes('legacy') ||
    lower.includes('ancient') ||
    lower.includes('compat') ||
    lower.includes('review')
  ) {
    return { label: 'Review recommended', tone: 'amber' }
  }
  return { label: 'Strong', tone: 'green' }
}

function serialSummary(connection: ConnectionDto): string | null {
  const cfg = connection.serialConfig
  if (!cfg) return null
  const parity = cfg.parity === 'odd' ? 'O' : cfg.parity === 'even' ? 'E' : 'N'
  return `${cfg.device} · ${cfg.baudRate} ${cfg.dataBits}${parity}${cfg.stopBits}`
}

function rdpClientLabel(client: string | null | undefined): string | null {
  if (!client || client === 'auto') return null
  if (client === 'freerdp') return 'FreeRDP'
  if (client === 'mstsc') return 'Windows Remote Desktop (mstsc)'
  if (client === 'remmina') return 'Remmina'
  return client
}

function sanitizedEndpoint(connection: ConnectionDto): string {
  const sanitize = (value: string) => value.trim().replace(/[\s\r\n\t]+/g, '')
  const host = sanitize(connection.host)
  if (!host) return ''
  const rawUser = connection.resolvedUsername ?? connection.username ?? ''
  const user = rawUser.includes('{{') ? '' : sanitize(rawUser)
  return user ? `${user}@${host}:${connection.port}` : `${host}:${connection.port}`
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
    runCaptured,
    launchConnection,
    launchDiscovered,
    notify,
    openAiSshTerminal,
    openConnectionEditor,
    openInspectorTab,
    openQuickConnect,
    openSettings,
    openVaultModal,
    openUtilities,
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
  const [runtimeOverrides, setRuntimeOverrides] = useState<Record<string, string>>({})
  const overrideVariables = selected ? templateVariables(selected) : []

  useEffect(() => {
    setRuntimeOverrides({})
  }, [selected?.id])

  const overridePayload = (): Record<string, string> =>
    Object.fromEntries(
      Object.entries(runtimeOverrides)
        .map(([name, value]) => [name, value.trim()] as const)
        .filter(([, value]) => value !== ''),
    )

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

  useEffect(() => {
    if (inspectorTab !== 'logs' || snapshot.activeVault.locked) return
    const refresh = () => {
      if (document.hidden) return
      void run(api.refreshSessions())
    }
    refresh()
    const timer = window.setInterval(refresh, 5000)
    window.addEventListener('focus', refresh)
    document.addEventListener('visibilitychange', refresh)
    return () => {
      window.clearInterval(timer)
      window.removeEventListener('focus', refresh)
      document.removeEventListener('visibilitychange', refresh)
    }
  }, [inspectorTab, snapshot.activeVault.locked, run])

  const probing = snapshot.probingConnectionId !== null && snapshot.probingConnectionId === selected?.id

  const selectedVaultIdentity = selected?.identityId
    ? snapshot.identities.vaultIdentities.find(identity => identity.id === selected.identityId)
    : undefined
  const selectedIdentityDisplay = selectedVaultIdentity?.linkedPersonalIdentity
    ? `${selectedVaultIdentity.name} → ${selectedVaultIdentity.linkedPersonalIdentity}`
    : (selectedVaultIdentity?.name ?? selected?.identityName ?? '—')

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
            {selected.protocol === 'SSH' ? (
              <div className="inline-flex items-center">
                <Button
                  variant="primary"
                  size="xs"
                  className="rounded-r-none border-r-0"
                  onClick={event => {
                    void launchConnection(selected.id, event.shiftKey, overridePayload())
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
                      aria-label="Launch options"
                      title="Launch options (AI-Assisted Terminal, New Session, SFTP)"
                      className="focus-ring inline-flex h-7 items-center justify-center rounded-r border border-[var(--accent-border)] bg-[var(--accent)] px-1.5 text-[var(--accent-fg)] transition-opacity hover:opacity-90"
                    >
                      <ChevronDown size={12} />
                    </button>
                  </DropdownMenu.Trigger>
                  <DropdownMenu.Portal>
                    <DropdownMenu.Content align="end" sideOffset={4} className={menuContentClass}>
                      <DropdownMenu.Item
                        className={menuItemClass}
                        disabled={snapshot.activeVault.locked}
                        onSelect={() => openAiSshTerminal(selected.id)}
                      >
                        <Sparkles size={14} className="text-[var(--accent)]" />
                        AI-Assisted Terminal
                      </DropdownMenu.Item>
                      <DropdownMenu.Item
                        className={menuItemClass}
                        onSelect={() => {
                          void launchConnection(selected.id, true, overridePayload())
                        }}
                      >
                        <Terminal size={14} className="text-[var(--text-muted)]" />
                        Open New Session
                      </DropdownMenu.Item>
                      <DropdownMenu.Item
                        className={menuItemClass}
                        disabled={snapshot.activeVault.locked}
                        onSelect={() => {
                          void run(api.launchSftp(selected.id, overridePayload()))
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
                variant="primary"
                size="xs"
                onClick={event => {
                  void launchConnection(selected.id, event.shiftKey, overridePayload())
                }}
                title="Launch (focuses existing session; Shift+Click for new)"
              >
                <Play size={12} />
                Launch
              </Button>
            )}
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
                void launchDiscovered(discovered.index)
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
        <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-[var(--bg-surface)] text-[var(--text-muted)]">
            <Terminal size={19} />
          </span>
          <div>
            <p className="text-[12.5px] font-medium">Nothing selected</p>
            <p className="mt-1 max-w-[230px] text-[11.5px] leading-relaxed text-[var(--text-muted)]">
              Pick a row in the table to see host details, Git history and session logs, or start a
              session right away.
            </p>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-1.5">
            <Button variant="primary" size="xs" onClick={() => openConnectionEditor(null)}>
              <Plus size={12} />
              New connection
            </Button>
            <Button variant="secondary" size="xs" onClick={openQuickConnect}>
              <Zap size={12} className="text-[var(--accent)]" />
              Quick Connect
            </Button>
          </div>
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
                      'mono rounded px-1 text-[11.5px]',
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
              onUnlock={() => openVaultModal('unlock')}
              probing={probing}
              identityDisplay={selectedIdentityDisplay}
              overrideVariables={overrideVariables}
              runtimeOverrides={runtimeOverrides}
              onOverrideChange={(name, value) =>
                setRuntimeOverrides(current => ({ ...current, [name]: value }))
              }
              onLaunchOverrides={() => {
                void launchConnection(selected.id, false, overridePayload())
              }}
              onApproveCommand={() => {
                const resolvedCommands = [
                  selected.resolvedProxyCommand
                    ? `Resolved proxy command: ${selected.resolvedProxyCommand}`
                    : null,
                  selected.resolvedInitScript
                    ? `Resolved init script: ${selected.resolvedInitScript}`
                    : null,
                  selected.resolvedCustomCommand
                    ? `Resolved custom command: ${selected.resolvedCustomCommand}`
                    : null,
                ].filter((line): line is string => line !== null)
                const description = [
                  'This vault stores a custom proxy command, init script or custom command. Approve it once on this machine so Pylora may run it when launching this connection.',
                  selected.commandUsesSharedDefaults
                    ? 'Expanded using shared folder defaults — review the resolved command carefully.'
                    : null,
                  ...resolvedCommands,
                  selected.commandApprovalDigest
                    ? `Approval digest: ${selected.commandApprovalDigest}`
                    : null,
                ]
                  .filter((line): line is string => line !== null)
                  .join('\n')
                confirm({
                  title: 'Approve custom command for this connection?',
                  description,
                  confirmLabel: 'Approve',
                  action: async () => {
                    await run(
                      api.approveConnectionCommand(selected.id, selected.commandApprovalDigest ?? ''),
                    )
                  },
                })
              }}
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
              onProbe={() => {
                void (async () => {
                  const outcome = await runCaptured(api.probeSshCiphers(selected.id))
                  if (outcome.error) {
                    notify(outcome.error, 'error')
                    return
                  }
                  if (outcome.snapshot?.notice.message) {
                    notify(outcome.snapshot.notice.message, outcome.snapshot.notice.tone)
                  }
                })()
              }}
              onCopy={() => {
                if (navigator.clipboard) {
                  void navigator.clipboard
                    .writeText(selected.launchPreview)
                    .then(() => notify('Launch preview copied', 'success'))
                    .catch(() => notify('Could not access the clipboard', 'error'))
                }
              }}
              onCopyEndpoint={() => {
                const endpoint = sanitizedEndpoint(selected)
                if (!endpoint) {
                  notify('This connection has no host to copy', 'error')
                  return
                }
                if (navigator.clipboard) {
                  void navigator.clipboard
                    .writeText(endpoint)
                    .then(() => notify(`Copied ${endpoint}`, 'success'))
                    .catch(() => notify('Could not access the clipboard', 'error'))
                }
              }}
              onDiagnostics={() => openUtilities(selected.host)}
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
                            <div className="flex items-center gap-1">
                              <Button
                                variant="ghost"
                                size="xs"
                                className="text-[var(--amber)] hover:bg-[var(--amber-tint)]"
                                onClick={() =>
                                  confirm({
                                    title: `Restore ${selected.name} to ${commit.shortHash}?`,
                                    description:
                                      'Pylora creates a new commit that restores only this connection to its exact state at this commit without changing other vault entries. History is never rewritten.',
                                    confirmLabel: 'Restore entry',
                                    tone: 'danger',
                                    action: async () => {
                                      await run(
                                        api.gitRestoreConnectionToCommit(
                                          selected.id,
                                          commit.hash,
                                        ),
                                      )
                                    },
                                  })
                                }
                              >
                                <RotateCcw size={12} />
                                Restore
                              </Button>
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
                <div className="space-y-2 px-3 py-4">
                  <p className="text-[11.5px] text-[var(--text-muted)]">
                    No commits touched this connection yet. View every commit across this repository
                    in the vault Git History modal.
                  </p>
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={() => openVaultModal('vault-git')}
                  >
                    <History size={12} />
                    Open Vault Git History
                  </Button>
                </div>
              )}
            </div>
          </Tabs.Content>

          <Tabs.Content value="logs" className="space-y-3 p-3">
            <LogsTab
              key={selected.id}
              connectionId={selected.id}
              logDir={inspector.logDir}
              layout={inspector.logLayout}
              sessions={inspector.sessions}
              allSessions={inspector.allVaultSessions}
              locked={snapshot.activeVault.locked}
              onOpenFolder={sessionId => {
                void run(api.openLogsFolder(sessionId))
              }}
              onOpen={(sessionId, artifact) => {
                void run(api.openSessionLog(sessionId, artifact))
              }}
              onOpenLoggingSettings={() => openSettings('logging')}
              onOpenAllLogs={() => openVaultModal('vault-logs')}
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
  onUnlock,
  probing,
  identityDisplay,
  overrideVariables,
  runtimeOverrides,
  onOverrideChange,
  onLaunchOverrides,
  onApproveCommand,
  onApproveSecret,
  onProbe,
  onCopy,
  onCopyEndpoint,
  onDiagnostics,
}: {
  connection: ConnectionDto
  locked: boolean
  onUnlock: () => void
  probing: boolean
  identityDisplay: string
  overrideVariables: string[]
  runtimeOverrides: Record<string, string>
  onOverrideChange: (name: string, value: string) => void
  onLaunchOverrides: () => void
  onApproveCommand: () => void
  onApproveSecret: () => void
  onProbe: () => void
  onCopy: () => void
  onCopyEndpoint: () => void
  onDiagnostics: () => void
}) {
  const security = sshSecurityLabel(connection.sshCipherTier)
  const serial = serialSummary(connection)
  const rdpClient = rdpClientLabel(connection.rdpClient)
  const hasCustomCommand = Boolean(
    connection.proxyCommand ||
      connection.initScript ||
      connection.resolvedProxyCommand ||
      connection.resolvedInitScript ||
      connection.resolvedCustomCommand,
  )
  const resolvedCommands: [string, string][] = []
  if (connection.resolvedProxyCommand) {
    resolvedCommands.push(['Resolved proxy command', connection.resolvedProxyCommand])
  }
  if (connection.resolvedInitScript) {
    resolvedCommands.push(['Resolved init script', connection.resolvedInitScript])
  }
  if (connection.resolvedCustomCommand) {
    resolvedCommands.push(['Resolved custom command', connection.resolvedCustomCommand])
  }
  return (
    <>
      {locked ? (
        <div className="flex items-center justify-between gap-2 rounded-lg border border-[var(--amber-border)] bg-[var(--amber-tint)] px-3 py-2 text-[11.5px] text-[var(--amber)]">
          <span className="flex items-center gap-2">
            <Lock size={13} className="shrink-0" />
            Vault locked — sensitive fields are masked.
          </span>
          <Button variant="secondary" size="xs" onClick={onUnlock}>
            Unlock vault
          </Button>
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
      {!locked && hasCustomCommand ? (
        <div className="rounded-lg border border-[var(--amber-border)] bg-[var(--amber-tint)] p-3 text-[11.5px] leading-relaxed text-[var(--amber)]">
          <div className="flex items-start gap-2">
            <ShieldCheck size={13} className="mt-px shrink-0" />
            <span>
              This connection has a custom command. Approve it once on this machine before Pylora
              runs it on launch.
            </span>
          </div>
          {resolvedCommands.length > 0 || connection.commandApprovalDigest ? (
            <div className="mt-2 space-y-2 rounded-md border border-[var(--amber-border)]/60 bg-[var(--bg-panel)]/50 p-2.5">
              {connection.commandUsesSharedDefaults ? (
                <p className="font-medium">
                  Expanded using shared folder defaults — review the resolved command carefully.
                </p>
              ) : null}
              {resolvedCommands.map(([label, value]) => (
                <div key={label}>
                  <p className="text-[11.5px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                    {label}
                  </p>
                  <pre className="mono mt-0.5 whitespace-pre-wrap break-all text-[11.5px] text-[var(--text-primary)]">
                    {value}
                  </pre>
                </div>
              ))}
              {connection.commandApprovalDigest ? (
                <div>
                  <p className="text-[11.5px] font-medium uppercase tracking-wide text-[var(--text-muted)]">
                    Approval digest
                  </p>
                  <p className="mono mt-0.5 break-all text-[11.5px] text-[var(--text-secondary)]">
                    {connection.commandApprovalDigest}
                  </p>
                </div>
              ) : null}
            </div>
          ) : null}
          <Button variant="secondary" size="xs" className="mt-2" onClick={onApproveCommand}>
            Approve custom command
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
          {connection.resolvedUsername ?? '—'}
        </KeyValueRow>
        <KeyValueRow label="Auth method">
          <Badge>{connection.authMethodLabel}</Badge>
        </KeyValueRow>
        <KeyValueRow label="Identity">
          <span className="inline-flex items-center gap-1.5">
            <KeyRound size={11} className="text-[var(--text-muted)]" />
            {identityDisplay}
          </span>
        </KeyValueRow>
        <KeyValueRow label="Secret ref" mono>
          {connection.secretRef ? (
            <span className="inline-flex max-w-full items-center gap-1.5 text-[var(--amber)]" title="Reference only — The secret value stays out of the app window">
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
        {serial ? (
          <KeyValueRow label="Serial" mono>
            {serial}
          </KeyValueRow>
        ) : null}
        {rdpClient ? (
          <KeyValueRow label="RDP client" mono>
            {rdpClient}
          </KeyValueRow>
        ) : null}
        {connection.proxyCommand ? (
          <KeyValueRow label="Proxy command" mono>
            {connection.proxyCommand}
          </KeyValueRow>
        ) : null}
        {connection.initScript ? (
          <KeyValueRow label="Init script" mono>
            {connection.initScript}
          </KeyValueRow>
        ) : null}
        <KeyValueRow label="SSH security">
          <span className="inline-flex items-center gap-1.5">
            {probing ? (
              <Loader2 size={12} className="animate-spin text-[var(--accent)]" />
            ) : connection.sshCipherTier ? (
              <Badge tone={security.tone}>{security.label}</Badge>
            ) : (
              <span className="text-[var(--text-muted)]">{security.label}</span>
            )}
            {connection.protocol === 'SSH' ? (
              <button
                type="button"
                onClick={onProbe}
                disabled={probing}
                title="Probe this SSH host over the network to inspect offered ciphers, key-exchange and host-key algorithms"
                className="focus-ring rounded px-1 text-[11.5px] font-medium text-[var(--accent)] hover:underline disabled:opacity-50"
              >
                Check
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

      <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
        <p className="text-[11.5px] font-semibold text-[var(--text-secondary)]">Quick actions</p>
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          <Button
            variant="secondary"
            size="xs"
            onClick={onCopyEndpoint}
            title="Copy sanitised host endpoint (never includes secrets)"
          >
            <ClipboardCopy size={12} />
            Copy Endpoint
          </Button>
          <Button
            variant="secondary"
            size="xs"
            onClick={onDiagnostics}
            title="Open Network Utilities pre-filled for this host"
          >
            <Activity size={12} />
            Diagnostics
          </Button>
        </div>
        <p className="mt-1.5 text-[11px] leading-snug text-[var(--text-muted)]">
          Copies the sanitised user@host:port endpoint and opens ping, traceroute, TCP and DNS
          checks for this host.
        </p>
      </div>

      {connection.sshTunnels && connection.sshTunnels.length > 0 ? (
        <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
          <div className="flex items-center justify-between gap-2 border-b border-[var(--border-color)] px-3 py-2">
            <span className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text-secondary)]">
              <Network size={12} />
              Port forwards
            </span>
            <span className="mono text-[11.5px] text-[var(--text-muted)]">
              {connection.sshTunnels.length}
            </span>
          </div>
          {connection.sshTunnels.map((tunnel, index) => {
            const kindLabel =
              tunnel.kind === 'local'
                ? 'LOCAL -L'
                : tunnel.kind === 'remote'
                  ? 'REMOTE -R'
                  : 'SOCKS -D'
            const tone =
              tunnel.kind === 'local' ? 'accent' : tunnel.kind === 'remote' ? 'amber' : 'green'
            const bind = `${tunnel.bindAddress ?? '127.0.0.1'}:${tunnel.bindPort}`
            const hasTarget = Boolean(tunnel.targetHost || tunnel.targetPort)
            const target = hasTarget
              ? `${tunnel.targetHost ?? '—'}:${tunnel.targetPort ?? '—'}`
              : null
            return (
              <div
                key={`${tunnel.kind}-${index}`}
                className="border-b border-[var(--border-color)]/60 px-3 py-2.5 last:border-b-0"
              >
                <div className="flex items-center gap-2">
                  <Badge tone={tone} className="shrink-0 font-semibold">
                    {kindLabel}
                  </Badge>
                  <span
                    className="mono min-w-0 flex-1 truncate text-[12px] text-[var(--text-primary)]"
                    title={target ? `${bind} → ${target}` : bind}
                  >
                    {bind}
                    {target ? (
                      <>
                        <span className="mx-1.5 text-[var(--text-muted)]">→</span>
                        {target}
                      </>
                    ) : null}
                  </span>
                </div>
                {tunnel.label ? (
                  <p className="mt-1 truncate text-[11.5px] text-[var(--text-muted)]" title={tunnel.label}>
                    {tunnel.label}
                  </p>
                ) : null}
              </div>
            )
          })}
        </div>
      ) : null}

      {overrideVariables.length > 0 ? (
        <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
          <div className="flex items-center justify-between gap-2 border-b border-[var(--border-color)] px-3 py-2">
            <span className="flex items-center gap-1.5 text-[11.5px] font-semibold text-[var(--text-secondary)]">
              <SlidersHorizontal size={12} />
              Launch overrides (one-off)
            </span>
            <Button variant="primary" size="xs" onClick={onLaunchOverrides}>
              <Play size={12} />
              Launch with overrides
            </Button>
          </div>
          <div className="space-y-2 p-3">
            <p className="text-[11px] leading-snug text-[var(--text-muted)]">
              Values entered here are used only for this launch and never saved.
            </p>
            {overrideVariables.map(name => (
              <Field key={name} label={name} htmlFor={`override-${name}`}>
                <input
                  id={`override-${name}`}
                  value={runtimeOverrides[name] ?? ''}
                  onChange={event => onOverrideChange(name, event.target.value)}
                  placeholder={`Value for ${name}`}
                  className={cn(inputClass, 'mono h-8 text-[12px]')}
                  spellCheck={false}
                />
              </Field>
            ))}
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
          Passwords are handed to the client securely, never on the command line.
        </p>
      </div>
    </>
  )
}

function snippetAround(line: string, query: string): string {
  const trimmed = query.trim()
  if (!trimmed) return line.length > 180 ? `${line.slice(0, 180)}…` : line
  const index = line.toLowerCase().indexOf(trimmed.toLowerCase())
  if (index < 0) return line.length > 180 ? `${line.slice(0, 180)}…` : line
  const start = Math.max(0, index - 60)
  const end = Math.min(line.length, index + trimmed.length + 120)
  return `${start > 0 ? '…' : ''}${line.slice(start, end)}${end < line.length ? '…' : ''}`
}

function HighlightedSnippet({ text, query }: { text: string; query: string }) {
  const snippet = snippetAround(text, query)
  const needle = query.trim().toLowerCase()
  if (!needle) return <>{snippet}</>
  const haystack = snippet.toLowerCase()
  const parts: ReactNode[] = []
  let cursor = 0
  let index = haystack.indexOf(needle)
  let key = 0
  while (index >= 0) {
    if (index > cursor) parts.push(snippet.slice(cursor, index))
    parts.push(
      <mark
        key={key++}
        className="rounded-sm bg-[var(--accent-tint)] px-0.5 text-[var(--text-primary)]"
      >
        {snippet.slice(index, index + needle.length)}
      </mark>,
    )
    cursor = index + needle.length
    index = haystack.indexOf(needle, cursor)
  }
  if (cursor < snippet.length) parts.push(snippet.slice(cursor))
  return <>{parts}</>
}

function LogsTab({
  connectionId,
  logDir,
  layout,
  sessions,
  allSessions,
  locked,
  onOpenFolder,
  onOpen,
  onOpenLoggingSettings,
  onOpenAllLogs,
}: {
  connectionId: string
  logDir: string
  layout: string
  sessions: SessionDto[]
  allSessions: SessionDto[]
  locked: boolean
  onOpenFolder: (sessionId?: string) => void
  onOpen: (sessionId: string, artifact: 'log' | 'raw' | 'cast') => void
  onOpenLoggingSettings: () => void
  onOpenAllLogs: () => void
}) {
  const [searchQuery, setSearchQuery] = useState('')
  const [searchScope, setSearchScope] = useState<'connection' | 'vault'>('connection')
  const [searchResults, setSearchResults] = useState<LogSearchMatchDto[]>([])
  const [searching, setSearching] = useState(false)
  const [searchError, setSearchError] = useState<string | null>(null)
  const [viewer, setViewer] = useState<{
    sessionId: string
    connectionName: string
    startLine: number
    totalLinesScanned: number
    lines: string[]
    truncated: boolean
    highlightLine: number | null
  } | null>(null)
  const [logLoading, setLogLoading] = useState(false)
  const [logLoadingMore, setLogLoadingMore] = useState(false)
  const [logError, setLogError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const sessionLabel = (sessionId: string, explicit?: string | null): string => {
    if (explicit) return explicit
    const match = [...sessions, ...allSessions].find(row => row.id === sessionId)
    return match?.connectionName ?? sessionId
  }

  useEffect(() => {
    if (!locked) return
    setSearchQuery('')
    setSearchResults([])
    setSearchError(null)
    setViewer(null)
    setLogError(null)
  }, [locked])

  useEffect(() => {
    const query = searchQuery.trim()
    if (locked || !query) {
      setSearchResults([])
      setSearching(false)
      setSearchError(null)
      return
    }
    let cancelled = false
    setSearching(true)
    const timer = window.setTimeout(() => {
      void api
        .searchSessionLogs(
          query,
          false,
          100,
          searchScope === 'connection' ? connectionId : undefined,
        )
        .then(results => {
          if (cancelled) return
          setSearchResults(results)
          setSearchError(null)
        })
        .catch(error => {
          if (cancelled) return
          setSearchResults([])
          setSearchError(error instanceof Error ? error.message : String(error))
        })
        .finally(() => {
          if (!cancelled) setSearching(false)
        })
    }, 250)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [searchQuery, locked, searchScope, connectionId])

  const loadLog = async (
    sessionId: string,
    connectionName: string,
    offset: number,
    append: boolean,
    highlightLine: number | null = null,
  ) => {
    if (locked) return
    if (append) setLogLoadingMore(true)
    else {
      setLogLoading(true)
      setLogError(null)
      setCopied(false)
    }
    try {
      const page = await api.readSessionLog(sessionId, offset, 300)
      if (append) {
        setViewer(current =>
          current && current.sessionId === sessionId
            ? {
                ...current,
                lines: [...current.lines, ...page.lines],
                totalLinesScanned: page.totalLinesScanned,
                truncated: page.truncated,
              }
            : current,
        )
      } else {
        setViewer({
          sessionId,
          connectionName,
          startLine: offset + 1,
          totalLinesScanned: page.totalLinesScanned,
          lines: page.lines,
          truncated: page.truncated,
          highlightLine,
        })
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      if (append) setLogError(message)
      else {
        setViewer(null)
        setLogError(message)
      }
    } finally {
      setLogLoading(false)
      setLogLoadingMore(false)
    }
  }

  const copyViewer = () => {
    if (!viewer || !navigator.clipboard) return
    void navigator.clipboard
      .writeText(viewer.lines.join('\n'))
      .then(() => {
        setCopied(true)
        window.setTimeout(() => setCopied(false), 1500)
      })
      .catch(() => setLogError('Could not access the clipboard'))
  }

  return (
    <>
      <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
        <div className="flex items-center justify-between gap-2">
          <span className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text-secondary)]">
            <Search size={12} />
            Search transcripts
          </span>
          {searching ? (
            <Loader2 size={12} className="animate-spin text-[var(--accent)]" />
          ) : searchQuery.trim() && !locked ? (
            <span className="mono text-[11.5px] text-[var(--text-muted)]">
              {searchResults.length} match{searchResults.length === 1 ? '' : 'es'}
            </span>
          ) : null}
        </div>
        <div className="mt-2 flex items-center gap-0.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-0.5">
          {(
            [
              ['connection', 'This connection'],
              ['vault', 'All vault logs'],
            ] as const
          ).map(([scope, label]) => (
            <button
              key={scope}
              type="button"
              onClick={() => setSearchScope(scope)}
              aria-pressed={searchScope === scope}
              className={cn(
                'focus-ring h-7 flex-1 rounded px-2 text-[11.5px] font-medium transition-colors',
                searchScope === scope
                  ? 'bg-[var(--bg-surface)] text-[var(--text-primary)]'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
              )}
            >
              {label}
            </button>
          ))}
        </div>
        <div className="relative mt-2">
          <Search
            size={13}
            className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
          />
          <input
            value={searchQuery}
            onChange={event => setSearchQuery(event.target.value)}
            disabled={locked}
            placeholder={
              locked
                ? 'Unlock the vault to search transcripts'
                : searchScope === 'connection'
                  ? 'Search this connection’s logs…'
                  : 'Search all session logs…'
            }
            aria-label="Search session logs"
            spellCheck={false}
            className={cn(inputClass, 'h-8 pl-8 pr-8 text-[12px]')}
          />
          {searchQuery ? (
            <button
              type="button"
              aria-label="Clear log search"
              onClick={() => setSearchQuery('')}
              className="focus-ring absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
            >
              <X size={12} />
            </button>
          ) : null}
        </div>
        {searchError ? (
          <p className="mt-2 text-[11.5px] leading-snug text-[var(--red)]">{searchError}</p>
        ) : null}
        {searchQuery.trim() && !locked && !searchError ? (
          searching && searchResults.length === 0 ? (
            <p className="mt-2 text-[11.5px] text-[var(--text-muted)]">Searching transcripts…</p>
          ) : searchResults.length > 0 ? (
            <div className="mt-2 max-h-[220px] divide-y divide-[var(--border-color)]/60 overflow-auto rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)]">
              {searchResults.map((match, index) => {
                const label = sessionLabel(match.sessionId, match.connectionName)
                const viewMatch = () => {
                  const offset = Math.max(0, match.lineNumber - 12)
                  void loadLog(match.sessionId, label, offset, false, match.lineNumber)
                }
                return (
                  <div
                    key={`${match.sessionId}-${match.lineNumber}-${index}`}
                    className="px-2.5 py-1.5 transition-colors hover:bg-[var(--bg-hover)]"
                  >
                    <button
                      type="button"
                      onClick={viewMatch}
                      className="focus-ring block w-full text-left"
                    >
                      <span className="flex items-center gap-1.5">
                        <span
                          className="min-w-0 truncate text-[11.5px] font-semibold text-[var(--text-primary)]"
                          title={label}
                        >
                          {label}
                        </span>
                        <span className="mono shrink-0 rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-1 text-[11.5px] text-[var(--text-muted)]">
                          L{match.lineNumber}
                        </span>
                      </span>
                      <span
                        className="mono mt-0.5 block truncate text-[11.5px] leading-relaxed text-[var(--text-secondary)]"
                        title={match.line}
                      >
                        <HighlightedSnippet text={match.line} query={searchQuery} />
                      </span>
                    </button>
                    <div className="mt-1 flex flex-wrap items-center gap-1">
                      <Button
                        variant="ghost"
                        size="xs"
                        className="h-6 px-1.5 text-[10.5px]"
                        onClick={viewMatch}
                        title="View inline"
                      >
                        <Eye size={11} />
                        View
                      </Button>
                      <Button
                        variant="ghost"
                        size="xs"
                        className="h-6 px-1.5 text-[10.5px]"
                        onClick={() => onOpen(match.sessionId, 'log')}
                        title="Open .log in the system handler"
                      >
                        <FileText size={11} />
                        Open .log
                      </Button>
                      <Button
                        variant="ghost"
                        size="xs"
                        className="h-6 px-1.5 text-[10.5px]"
                        onClick={() => onOpenFolder(match.sessionId)}
                        title="Reveal this log file"
                      >
                        <FolderOpen size={11} />
                        Folder
                      </Button>
                    </div>
                  </div>
                )
              })}
            </div>
          ) : (
            <p className="mt-2 text-[11.5px] text-[var(--text-muted)]">
              No transcript lines match “{searchQuery.trim()}”.
            </p>
          )
        ) : null}
      </div>

      {logError ? (
        <div className="rounded-lg border border-[var(--red-border)] bg-[var(--red-tint)] px-3 py-2 text-[11.5px] text-[var(--tone-red-fg)]">
          {logError}
        </div>
      ) : null}

      {viewer ? (
        <div className="overflow-hidden rounded-lg border border-[var(--accent-border)] bg-[var(--bg-panel)]">
          <div className="flex items-center justify-between gap-2 border-b border-[var(--border-color)] px-3 py-2">
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold text-[var(--text-primary)]" title={viewer.connectionName}>
                {viewer.connectionName}
              </p>
              <p className="mono truncate text-[11px] text-[var(--text-muted)]" title={viewer.sessionId}>
                {basename(viewer.sessionId)} · lines {viewer.startLine}–{viewer.startLine + Math.max(0, viewer.lines.length - 1)}
              </p>
            </div>
            <div className="flex shrink-0 items-center gap-1">
              <Button
                variant="ghost"
                size="xs"
                className="h-6 px-2 text-[11.5px]"
                onClick={copyViewer}
                disabled={viewer.lines.length === 0}
                title="Copy visible transcript"
              >
                {copied ? <Check size={12} /> : <ClipboardCopy size={12} />}
                {copied ? 'Copied' : 'Copy'}
              </Button>
              <Button
                variant="ghost"
                size="xs"
                className="h-6 px-2 text-[11.5px]"
                onClick={() => setViewer(null)}
              >
                <X size={12} />
                Close
              </Button>
            </div>
          </div>
          <div className="max-h-[300px] overflow-auto bg-[var(--bg-canvas)] py-2">
            {logLoading ? (
              <div className="flex items-center gap-2 px-3 py-4 text-[11.5px] text-[var(--text-muted)]">
                <Loader2 size={13} className="animate-spin text-[var(--accent)]" />
                Loading transcript…
              </div>
            ) : viewer.lines.length > 0 ? (
              viewer.lines.map((line, index) => {
                const lineNumber = viewer.startLine + index
                const highlighted = viewer.highlightLine === lineNumber
                return (
                  <div
                    key={`${lineNumber}-${index}`}
                    className={cn(
                      'mono flex gap-3 px-3 text-[12px] leading-relaxed',
                      highlighted && 'bg-[var(--accent-tint)]',
                    )}
                  >
                    <span className="w-9 shrink-0 select-none text-right text-[11px] text-[var(--text-muted)] opacity-70">
                      {lineNumber}
                    </span>
                    <span className="min-w-0 flex-1 whitespace-pre-wrap break-words text-[var(--text-primary)]">
                      {line || ' '}
                    </span>
                  </div>
                )
              })
            ) : (
              <p className="px-3 py-4 text-[11.5px] text-[var(--text-muted)]">Transcript is empty.</p>
            )}
          </div>
          {viewer.truncated ? (
            <div className="border-t border-[var(--border-color)] px-3 py-2">
              <Button
                variant="secondary"
                size="xs"
                className="w-full"
                disabled={logLoadingMore}
                onClick={() => {
                  const offset = Math.max(viewer.totalLinesScanned, viewer.startLine - 1 + viewer.lines.length)
                  void loadLog(viewer.sessionId, viewer.connectionName, offset, true)
                }}
              >
                {logLoadingMore ? <Loader2 size={12} className="animate-spin" /> : <ArrowDownToLine size={12} />}
                Load more
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}

      <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
        <div className="flex items-center justify-between gap-2">
          <span className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text-secondary)]">
            <FileTerminal size={12} />
            Log directory
          </span>
          <Badge tone="green">Private · outside Git vaults</Badge>
        </div>
        <p className="mono mt-2 break-all text-[11.5px] leading-relaxed text-[var(--text-primary)]">
          {logDir}
        </p>
        <div className="mt-2 flex items-center justify-between gap-2">
          <span
            className="min-w-0 truncate text-[11.5px] text-[var(--text-muted)]"
            title={`Layout: ${layout}`}
          >
            Layout: {layout}
          </span>
          <Button
            variant="secondary"
            size="xs"
            className="shrink-0 whitespace-nowrap"
            onClick={() => onOpenFolder()}
          >
            <ExternalLink size={12} />
            Open folder
          </Button>
        </div>
      </div>

      <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
        <div className="flex items-center justify-between gap-2 border-b border-[var(--border-color)] px-3 py-2">
          <span className="text-xs font-semibold text-[var(--text-secondary)]">Session recordings</span>
          <span className="mono text-[11.5px] text-[var(--text-muted)]">{sessions.length}</span>
        </div>
        {sessions.length > 0 ? (
          sessions.map(session => (
            <div
              key={session.id}
              className="border-b border-[var(--border-color)]/60 px-3 py-2 last:border-b-0"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="truncate text-[13px] font-medium" title={session.connectionName}>
                    {session.connectionName}
                  </p>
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
              <div className="mt-1.5 flex flex-wrap items-center gap-1">
                <Button
                  variant="secondary"
                  size="xs"
                  className="h-6 px-2 text-[11.5px]"
                  disabled={locked || !session.logPath || logLoading}
                  title={
                    locked
                      ? 'Unlock the vault to view transcripts'
                      : session.logPath
                        ? 'View clean transcript inline'
                        : 'No clean .log transcript'
                  }
                  onClick={() => {
                    void loadLog(session.id, session.connectionName, 0, false)
                  }}
                >
                  <Eye size={12} />
                  View
                </Button>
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
                    title={path ?? `No .${label} artefact`}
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
                <span
                  className="mono ml-auto max-w-[130px] truncate text-[11px] text-[var(--text-muted)]"
                  title={basename(session.logPath ?? session.rawPath ?? session.id)}
                >
                  {basename(session.logPath ?? session.rawPath ?? session.id)}
                </span>
              </div>
            </div>
          ))
        ) : (
          <div className="px-3 py-5 text-center">
            <p className="text-[13px] font-semibold">No sessions for this connection</p>
            <p className="mt-1 text-[11.5px] text-[var(--text-muted)]">
              Launch this connection with logging enabled; the raw output and readable transcript
              land in the local log directory outside Git.
            </p>
            <div className="mt-3 flex flex-wrap items-center justify-center gap-1.5">
              <Button variant="secondary" size="xs" onClick={onOpenLoggingSettings}>
                <SlidersHorizontal size={12} />
                Logging Settings
              </Button>
              <Button variant="secondary" size="xs" onClick={onOpenAllLogs}>
                <FileTerminal size={12} />
                All Vault Logs
              </Button>
            </div>
          </div>
        )}
      </div>

      <p className="px-1 text-[11.5px] leading-relaxed text-[var(--text-muted)]">
        <History size={11} className="mr-1 inline" />
        Logs are written with owner-only permissions outside every vault, so a transcript can never
        be committed to a shared repository.
      </p>
    </>
  )
}
