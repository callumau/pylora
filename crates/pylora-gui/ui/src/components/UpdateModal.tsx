import { Download, Loader2, ShieldCheck } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '@/lib/api'
import type { UpdateCheckDto } from '@/lib/types'
import { Badge, Button, FormError, Modal } from '@/components/ui'

function versionLabel(version: string): string {
  return `v${version.replace(/^v/, '')}`
}

function formatArtifactSize(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${bytes} B`
}

function channelLabel(channel: string): string {
  return channel === 'prerelease' || channel === 'pre-release' ? 'Pre-release' : 'Stable'
}

export default function UpdateModal({
  open,
  onOpenChange,
  updateState,
  onSkip,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  updateState: UpdateCheckDto | null
  onSkip: (version: string | null) => Promise<void> | void
}) {
  const [installing, setInstalling] = useState(false)
  const [skipping, setSkipping] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const available = updateState?.status === 'available' ? updateState.available : null

  useEffect(() => {
    if (!open) return
    setError(null)
    setInstalling(false)
    setSkipping(false)
  }, [open, available?.version])

  const handleInstall = async () => {
    if (!available) return
    setInstalling(true)
    setError(null)
    try {
      await api.installVerifiedUpdate(available.version)
      onOpenChange(false)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setInstalling(false)
    }
  }

  const handleSkip = async () => {
    if (!available) return
    setSkipping(true)
    try {
      await onSkip(available.version)
      onOpenChange(false)
    } finally {
      setSkipping(false)
    }
  }

  const currentVersion = updateState?.currentVersion ?? ''
  const installMode = updateState?.installMode ?? 'in-app'
  const packageManagerInstall = installMode === 'package-manager'
  const canInstallInApp = installMode === 'in-app' && available?.canInstallInApp === true

  return (
    <Modal
      open={open}
      onOpenChange={next => {
        if (installing && !next) return
        onOpenChange(next)
      }}
      title="Update available"
      description="A cryptographically verified release is ready to review."
      icon={<Download size={16} />}
      size="lg"
    >
      {available ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="accent">
              {versionLabel(currentVersion || updateState?.currentVersion || '')} →{' '}
              {versionLabel(available.version)}
            </Badge>
            <Badge tone={channelLabel(available.channel) === 'Pre-release' ? 'amber' : 'neutral'}>
              {channelLabel(available.channel)}
            </Badge>
            <span className="text-[11px] text-[var(--text-muted)]">
              {formatArtifactSize(available.sizeBytes)}
            </span>
          </div>

          <div className="rounded-lg border border-[var(--green-border)] bg-[var(--green-tint)]/50 p-3.5">
            <div className="flex items-start gap-2">
              <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-[var(--green-tint)] text-[var(--green)]">
                <ShieldCheck size={16} />
              </span>
              <div className="min-w-0">
                <p className="text-[12.5px] font-semibold text-[var(--tone-green-fg)]">
                  Verified Hybrid PQC signature (ML-DSA-87 + Ed25519)
                </p>
                <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                  The signed update manifest (ML-DSA-87 + Ed25519) was verified in Rust before
                  this dialog opened. The installer artifact&apos;s SHA3-256 digest and size will be
                  verified after download before installation.
                </p>
              </div>
            </div>
            <div className="mt-3 grid grid-cols-1 gap-1.5 text-[11.5px] sm:grid-cols-2">
              <p className="flex min-w-0 items-center gap-1.5">
                <span className="shrink-0 text-[var(--text-muted)]">Signer:</span>
                <span className="mono truncate">{available.signerId}</span>
              </p>
              <p className="flex min-w-0 items-center gap-1.5">
                <span className="shrink-0 text-[var(--text-muted)]">Artifact size:</span>
                <span className="mono truncate">{formatArtifactSize(available.sizeBytes)}</span>
              </p>
              <p className="flex min-w-0 items-center gap-1.5 sm:col-span-2">
                <span className="shrink-0 text-[var(--text-muted)]">Fingerprint:</span>
                <span className="mono min-w-0 truncate" title={available.signerFingerprint}>
                  {available.signerFingerprint}
                </span>
              </p>
              <p className="flex min-w-0 items-center gap-1.5 sm:col-span-2">
                <span className="shrink-0 text-[var(--text-muted)]">SHA3-256:</span>
                <span className="mono min-w-0 truncate" title={available.sha3256}>
                  {available.sha3256.slice(0, 24)}
                  {available.sha3256.length > 24 ? '…' : ''}
                </span>
              </p>
            </div>
          </div>

          <div>
            <h3 className="text-[13px] font-semibold">Cumulative changelog</h3>
            <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
              All releases between your current version and {versionLabel(available.version)}.
            </p>
            <div className="mt-2 max-h-[280px] space-y-2 overflow-y-auto pr-1">
              {available.changelog.length === 0 ? (
                <p className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-4 text-center text-[12px] text-[var(--text-muted)]">
                  No changelog entries included in this release.
                </p>
              ) : (
                available.changelog.map(entry => (
                  <div
                    key={entry.version}
                    className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5"
                  >
                    <div className="flex flex-wrap items-baseline gap-2">
                      <h4 className="text-[12.5px] font-semibold">
                        {versionLabel(entry.version)}
                      </h4>
                      {entry.date ? (
                        <span className="mono text-[10.5px] text-[var(--text-muted)]">
                          {entry.date}
                        </span>
                      ) : null}
                    </div>
                    <ul className="mt-1.5 list-disc space-y-1 pl-4 text-[12px] leading-relaxed text-[var(--text-secondary)]">
                      {entry.notes.map((note, index) => (
                        <li key={`${entry.version}-${index}`}>{note}</li>
                      ))}
                    </ul>
                  </div>
                ))
              )}
            </div>
          </div>

          {packageManagerInstall ? (
            <div className="space-y-3 rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] p-3.5">
              <p className="text-[12px] leading-relaxed text-[var(--text-secondary)]">
                Pylora was installed via your system package manager. Upgrade using{' '}
                <span className="mono">apt</span> / <span className="mono">dnf</span> or download
                the latest package from GitHub Releases.
              </p>
              <div>
                <p className="text-[11px] font-medium text-[var(--text-muted)]">
                  Verified release URL
                </p>
                <p className="mono mt-1 select-all break-all rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-2.5 py-2 text-[11px] text-[var(--text-secondary)]">
                  {available.downloadUrl}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={skipping}
                  onClick={() => onOpenChange(false)}
                >
                  Remind Me Later
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={skipping}
                  onClick={() => void handleSkip()}
                >
                  Skip {versionLabel(available.version)}
                </Button>
              </div>
            </div>
          ) : canInstallInApp ? (
            <div className="space-y-3 rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] p-3.5">
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="primary"
                  size="sm"
                  disabled={installing || skipping}
                  onClick={() => void handleInstall()}
                >
                  {installing ? (
                    <Loader2 size={14} className="animate-spin" />
                  ) : (
                    <Download size={14} />
                  )}
                  {installing ? 'Downloading, verifying & installing…' : 'Install & Restart'}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={installing}
                  onClick={() => onOpenChange(false)}
                >
                  Remind Me Later
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={installing || skipping}
                  onClick={() => void handleSkip()}
                >
                  Skip {versionLabel(available.version)}
                </Button>
              </div>
              {error ? <FormError message={error} /> : null}
            </div>
          ) : (
            <div className="space-y-3 rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] p-3.5">
              <p className="text-[12px] leading-relaxed text-[var(--text-secondary)]">
                In-app binary installation requires a configured Tauri minisign verification key.
                You can download and verify the artifact manually below.
              </p>
              <div>
                <p className="text-[11px] font-medium text-[var(--text-muted)]">
                  Verified artifact URL
                </p>
                <p className="mono mt-1 select-all break-all rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-2.5 py-2 text-[11px] text-[var(--text-secondary)]">
                  {available.downloadUrl}
                </p>
              </div>
              <div>
                <p className="text-[11px] font-medium text-[var(--text-muted)]">SHA3-256</p>
                <p className="mono mt-1 select-all break-all rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-2.5 py-2 text-[11px] text-[var(--text-secondary)]">
                  {available.sha3256}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={skipping}
                  onClick={() => onOpenChange(false)}
                >
                  Remind Me Later
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={skipping}
                  onClick={() => void handleSkip()}
                >
                  Skip {versionLabel(available.version)}
                </Button>
              </div>
            </div>
          )}
        </div>
      ) : (
        <p className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-4 text-center text-[12px] text-[var(--text-muted)]">
          No verified update is currently available.
        </p>
      )}
    </Modal>
  )
}
