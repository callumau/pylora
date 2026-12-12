import {
  ArrowDownToLine,
  ArrowUpFromLine,
  CircleDot,
  Download,
  ExternalLink,
  FileTerminal,
  FileText,
  GitBranch,
  GitCommitHorizontal,
  History,
  KeyRound,
  Loader2,
  Lock,
  Plus,
  RefreshCcw,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
  Undo2,
  Unlock,
} from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { api } from '@/lib/api'
import type { SessionDto } from '@/lib/types'
import { basename, cn, formatBytes, formatDuration, formatIsoTimestamp, formatTimestamp, toneClass } from '@/lib/utils'
import { useWorkspace, type ConfirmOptions, type VaultModalKind } from '@/lib/workspace'
import { Badge, Button, Field, FormError, inputClass, Modal, Switch } from '@/components/ui'

/** Shortest vault password Pylora accepts when a vault is encrypted. */
const MIN_VAULT_PASSWORD = 10

/** Hint line with a live character counter that turns green at the minimum. */
function PasswordHint({ length, label }: { length: number; label: string }) {
  const met = length >= MIN_VAULT_PASSWORD
  return (
    <span className="flex items-center justify-between gap-2">
      <span>{label}</span>
      <span
        className={cn(
          'mono shrink-0 whitespace-nowrap',
          met ? 'text-[var(--green)]' : 'text-[var(--text-muted)]',
        )}
      >
        {length} / {MIN_VAULT_PASSWORD} chars
      </span>
    </span>
  )
}

/** Footer submit button that reports progress while the backend works. */
function SubmitButton({
  submitting,
  label,
  busyLabel,
  icon,
  disabled,
  onClick,
}: {
  submitting: boolean
  label: string
  busyLabel: string
  icon: ReactNode
  disabled?: boolean
  onClick: () => void
}) {
  return (
    <Button variant="primary" onClick={onClick} disabled={submitting || disabled}>
      {submitting ? <Loader2 size={14} className="animate-spin" /> : icon}
      {submitting ? busyLabel : label}
    </Button>
  )
}

export default function VaultModals({
  modal,
  onClose,
}: {
  modal: VaultModalKind | null
  onClose: () => void
}) {
  if (modal === 'create-vault') return <CreateVaultDialog onClose={onClose} />
  if (modal === 'clone-vault') return <CloneVaultDialog onClose={onClose} />
  if (modal === 'unlock') return <UnlockVaultDialog onClose={onClose} />
  if (modal === 'encrypt') return <EncryptVaultDialog onClose={onClose} />
  if (modal === 'vault-settings') return <VaultSettingsDialog onClose={onClose} />
  if (modal === 'vault-git') return <VaultGitModal onClose={onClose} />
  if (modal === 'vault-logs') return <VaultLogsModal onClose={onClose} />
  return null
}

function passwordInputClass() {
  return cn(inputClass, 'mono tracking-[0.12em]')
}

/** Opt-in switch for caching the vault passphrase in the OS keychain. */
function KeychainSwitch({
  checked,
  onCheckedChange,
  hint,
}: {
  checked: boolean
  onCheckedChange: (checked: boolean) => void
  hint: string
}) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
      <div className="min-w-0">
        <p className="flex items-center gap-1.5 text-[12.5px] font-medium">
          <KeyRound size={13} className="text-[var(--accent)]" />
          Remember passphrase in OS Keychain
        </p>
        <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">{hint}</p>
      </div>
      <Switch
        checked={checked}
        onCheckedChange={onCheckedChange}
        label="Remember passphrase in OS Keychain"
      />
    </div>
  )
}

function CreateVaultDialog({ onClose }: { onClose: () => void }) {
  const { runCaptured } = useWorkspace()
  const [name, setName] = useState('')
  const [encrypt, setEncrypt] = useState(true)
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    return () => setPassword('')
  }, [])

  const submit = async () => {
    const trimmed = name.trim()
    if (!trimmed) {
      setError('Vault name cannot be empty')
      return
    }
    if (encrypt && password.length < MIN_VAULT_PASSWORD) {
      // Keep the typed password so the user can finish it.
      setError(`Vault password must be at least ${MIN_VAULT_PASSWORD} characters`)
      return
    }
    setError(null)
    setSubmitting(true)
    const submitted = password
    setPassword('')
    try {
      const { snapshot: next, error: failure } = await runCaptured(
        api.createVault(trimmed, encrypt, encrypt ? submitted : null, remember),
      )
      if (failure) {
        setError(failure)
        return
      }
      if (next) onClose()
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Modal
      open
      onOpenChange={open => {
        if (!open) onClose()
      }}
      title="New Vault"
      description="A vault is a Git repository with one canonical JSON file per entity."
      icon={<Plus size={16} />}
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <SubmitButton
            submitting={submitting}
            label="Create vault"
            busyLabel="Creating…"
            icon={<Plus size={14} />}
            onClick={() => void submit()}
          />
        </>
      }
    >
      <div className="space-y-4">
        <FormError message={error} />

        <Field label="Vault name" htmlFor="vault-name">
          <input
            id="vault-name"
            value={name}
            onChange={event => {
              setError(null)
              setName(event.target.value)
            }}
            placeholder="acme-infra"
            className={inputClass}
            autoFocus
          />
        </Field>

        <div className="flex items-center justify-between gap-4 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
          <div className="min-w-0">
            <p className="flex items-center gap-1.5 text-[12.5px] font-medium">
              <ShieldCheck size={14} className="text-[var(--accent)]" />
              PQC encryption at rest
            </p>
            <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
              Argon2id wraps the VMK; every file is sealed with XChaCha20-Poly1305.
            </p>
          </div>
          <Switch
            checked={encrypt}
            onCheckedChange={value => {
              setError(null)
              setEncrypt(value)
            }}
            label="Encrypt vault"
          />
        </div>

        {encrypt ? (
          <>
            <Field
              label="Vault password"
              htmlFor="vault-password"
              hint={
                <PasswordHint
                  length={password.length}
                  label="Minimum 10 characters — never stored in the vault."
                />
              }
            >
              <input
                id="vault-password"
                type="password"
                value={password}
                onChange={event => {
                  setError(null)
                  setPassword(event.target.value)
                }}
                onKeyDown={event => {
                  if (event.key === 'Enter') {
                    event.preventDefault()
                    void submit()
                  }
                }}
                placeholder="Choose a strong vault password"
                autoComplete="new-password"
                spellCheck={false}
                className={passwordInputClass()}
              />
            </Field>
            <KeychainSwitch
              checked={remember}
              onCheckedChange={setRemember}
              hint="Stores the passphrase with your OS credential store — the CLI receives it over stdin, never argv."
            />
          </>
        ) : (
          <p className="rounded-md border border-[var(--amber-border)] bg-[var(--amber-tint)] px-3 py-2 text-[11px] leading-relaxed text-[var(--amber)]">
            A plaintext vault keeps infrastructure metadata readable on the Git host. You can enable
            encryption later from Vault Settings.
          </p>
        )}
      </div>
    </Modal>
  )
}

function CloneVaultDialog({ onClose }: { onClose: () => void }) {
  const { runCaptured } = useWorkspace()
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  const submit = async () => {
    if (!name.trim()) {
      setError('Vault name cannot be empty')
      return
    }
    if (!url.trim()) {
      setError('Enter the Git remote URL to clone')
      return
    }
    setError(null)
    setSubmitting(true)
    try {
      const { snapshot: next, error: failure } = await runCaptured(
        api.cloneVault(name.trim(), url.trim()),
      )
      if (failure) {
        setError(failure)
        return
      }
      if (next) onClose()
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Modal
      open
      onOpenChange={open => {
        if (!open) onClose()
      }}
      title="Clone Git Vault"
      description="Uses the system git binary, so SSH keys, YubiKeys and proxies work natively."
      icon={<Download size={16} />}
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <SubmitButton
            submitting={submitting}
            label="Clone vault"
            busyLabel="Cloning…"
            icon={<Download size={14} />}
            onClick={() => void submit()}
          />
        </>
      }
    >
      <div className="space-y-4">
        <FormError message={error} />

        <Field label="Vault name" htmlFor="clone-name">
          <input
            id="clone-name"
            value={name}
            onChange={event => {
              setError(null)
              setName(event.target.value)
            }}
            placeholder="team-infra"
            className={inputClass}
            autoFocus
          />
        </Field>
        <Field
          label="Git remote URL"
          htmlFor="clone-url"
          hint="https://, ssh:// or git@host:repo.git"
        >
          <input
            id="clone-url"
            value={url}
            onChange={event => {
              setError(null)
              setUrl(event.target.value)
            }}
            onKeyDown={event => {
              if (event.key === 'Enter') {
                event.preventDefault()
                void submit()
              }
            }}
            placeholder="git@github.com:acme/team-infra.git"
            className={cn(inputClass, 'mono')}
            spellCheck={false}
          />
        </Field>
        <p className="rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2 text-[11px] leading-relaxed text-[var(--text-muted)]">
          Cloned vaults are mounted under{' '}
          <span className="mono">~/.local/share/pylora/vaults/</span>. Encrypted vaults ask for the
          vault password before any entity is read.
        </p>
      </div>
    </Modal>
  )
}

function UnlockVaultDialog({ onClose }: { onClose: () => void }) {
  const { snapshot, runCaptured } = useWorkspace()
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [keychainSubmitting, setKeychainSubmitting] = useState(false)

  const submit = async () => {
    if (!password) {
      setError('Enter the vault password to unlock')
      return
    }
    setError(null)
    setSubmitting(true)
    const submitted = password
    setPassword('')
    try {
      const { snapshot: next, error: failure } = await runCaptured(
        api.unlockVault(submitted, remember),
      )
      if (failure) {
        setError(failure)
        return
      }
      if (next) onClose()
    } finally {
      setSubmitting(false)
    }
  }

  const unlockFromKeychain = async () => {
    setError(null)
    setKeychainSubmitting(true)
    try {
      const { snapshot: next, error: failure } = await runCaptured(
        api.unlockVaultFromKeychain(),
      )
      if (failure) {
        setError(failure)
        return
      }
      if (next) onClose()
    } finally {
      setKeychainSubmitting(false)
    }
  }

  return (
    <Modal
      open
      onOpenChange={open => {
        if (!open) onClose()
      }}
      title={`Unlock ${snapshot.activeVault.name}`}
      description={
        remember
          ? 'The password unwraps the vault master key in memory. Stored in your OS Keychain for automatic unlock; never written to Git.'
          : 'The password unwraps the vault master key in memory. Stays in memory only for this session; never written to disk or Git.'
      }
      icon={<Unlock size={16} />}
      size="sm"
      footer={
        <>
          {snapshot.activeVault.hasKeychainPassphrase ? (
            <Button
              variant="secondary"
              onClick={() => void unlockFromKeychain()}
              disabled={submitting || keychainSubmitting}
            >
              {keychainSubmitting ? (
                <Loader2 size={14} className="animate-spin" />
              ) : (
                <KeyRound size={14} />
              )}
              {keychainSubmitting ? 'Unlocking…' : 'Unlock with OS Keychain'}
            </Button>
          ) : null}
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <SubmitButton
            submitting={submitting}
            label="Unlock vault"
            busyLabel="Unlocking…"
            icon={<Unlock size={14} />}
            onClick={() => void submit()}
          />
        </>
      }
    >
      <div className="space-y-4">
        <FormError message={error} />

        <Field label="Vault password" htmlFor="unlock-password">
          <input
            id="unlock-password"
            type="password"
            value={password}
            onChange={event => {
              setError(null)
              setPassword(event.target.value)
            }}
            onKeyDown={event => {
              if (event.key === 'Enter') {
                event.preventDefault()
                void submit()
              }
            }}
            placeholder="Enter the vault password"
            autoComplete="current-password"
            spellCheck={false}
            autoFocus
            className={passwordInputClass()}
          />
        </Field>
        <KeychainSwitch
          checked={remember}
          onCheckedChange={setRemember}
          hint={
            snapshot.activeVault.hasKeychainPassphrase
              ? 'A passphrase is already saved for this vault; this replaces it.'
              : 'Lets Pylora unlock this vault on the next open without a prompt.'
          }
        />
        <p className="mono break-all rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2 text-[10.5px] leading-relaxed text-[var(--text-muted)]">
          {snapshot.activeVault.root}
        </p>
        <p className="text-[11px] leading-relaxed text-[var(--text-muted)]">
          The submit handler clears the input immediately and drops every plaintext buffer after the
          vault key is unwrapped.
        </p>
      </div>
    </Modal>
  )
}

function EncryptVaultDialog({ onClose }: { onClose: () => void }) {
  const { snapshot, runCaptured } = useWorkspace()
  const [password, setPassword] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [remember, setRemember] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  const submit = async () => {
    if (password.length < MIN_VAULT_PASSWORD) {
      // Keep both fields so the user can keep typing.
      setError(`Vault password must be at least ${MIN_VAULT_PASSWORD} characters`)
      return
    }
    if (password !== confirmation) {
      setError('Passwords do not match')
      return
    }
    setError(null)
    setSubmitting(true)
    const submitted = password
    setPassword('')
    setConfirmation('')
    try {
      const { snapshot: next, error: failure } = await runCaptured(
        api.encryptVault(submitted, remember),
      )
      if (failure) {
        setError(failure)
        return
      }
      if (next) onClose()
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Modal
      open
      onOpenChange={open => {
        if (!open) onClose()
      }}
      title={`Encrypt ${snapshot.activeVault.name}`}
      description="Seal every entity and the vault manifest for the Git remote."
      icon={<ShieldCheck size={16} />}
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <SubmitButton
            submitting={submitting}
            label="Encrypt vault"
            busyLabel="Encrypting…"
            icon={<ShieldCheck size={14} />}
            onClick={() => void submit()}
          />
        </>
      }
    >
      <div className="space-y-4">
        <FormError message={error} />

        <div className="rounded-md border border-[var(--amber-border)] bg-[var(--amber-tint)] px-3 py-2 text-[11px] leading-relaxed text-[var(--amber)]">
          The password cannot be recovered. Save it in a password manager before continuing — or
          let Pylora cache it in your OS keychain below.
        </div>
        <Field
          label="New vault password"
          htmlFor="encrypt-password"
          hint={<PasswordHint length={password.length} label="Minimum 10 characters." />}
        >
          <input
            id="encrypt-password"
            type="password"
            value={password}
            onChange={event => {
              setError(null)
              setPassword(event.target.value)
            }}
            placeholder="Choose a strong vault password"
            autoComplete="new-password"
            spellCheck={false}
            autoFocus
            className={passwordInputClass()}
          />
        </Field>
        <Field label="Confirm password" htmlFor="encrypt-confirmation">
          <input
            id="encrypt-confirmation"
            type="password"
            value={confirmation}
            onChange={event => {
              setError(null)
              setConfirmation(event.target.value)
            }}
            onKeyDown={event => {
              if (event.key === 'Enter') {
                event.preventDefault()
                void submit()
              }
            }}
            placeholder="Repeat the vault password"
            autoComplete="new-password"
            spellCheck={false}
            className={passwordInputClass()}
          />
        </Field>
        <KeychainSwitch
          checked={remember}
          onCheckedChange={setRemember}
          hint="Stores the new passphrase with your OS credential store so this vault opens without a prompt."
        />
      </div>
    </Modal>
  )
}

function VaultSettingsDialog({ onClose }: { onClose: () => void }) {
  const { snapshot, run, runCaptured, openVaultModal } = useWorkspace()
  const vault = snapshot.activeVault
  // The snapshot's remote is redacted (`***@`), so it is never pre-filled into
  // an editable field: only a freshly typed URL can be saved.
  const currentRemote = vault.gitRemote === 'No remote configured' ? '' : vault.gitRemote
  const [remote, setRemote] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  const saveRemote = async () => {
    const nextRemote = remote.trim()
    if (!nextRemote) {
      setError('Enter the Git remote URL before saving')
      return
    }
    setError(null)
    setSubmitting(true)
    try {
      const { snapshot: next, error: failure } = await runCaptured(api.setGitRemote(nextRemote))
      if (failure) {
        setError(failure)
        return
      }
      if (next) onClose()
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Modal
      open
      onOpenChange={open => {
        if (!open) onClose()
      }}
      title="Vault Settings"
      description={vault.name}
      icon={<ShieldCheck size={16} />}
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          <SubmitButton
            submitting={submitting}
            label="Save remote"
            busyLabel="Saving…"
            icon={<GitBranch size={14} />}
            disabled={!remote.trim()}
            onClick={() => void saveRemote()}
          />
        </>
      }
    >
      <div className="space-y-4">
        <FormError message={error} />

        <div className="grid grid-cols-2 gap-3">
          <div className="rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              Branch
            </p>
            <p className="mono mt-0.5 flex items-center gap-1.5 text-[12px]">
              <GitBranch size={12} className="text-[var(--accent)]" />
              {vault.branch}
            </p>
          </div>
          <div className="rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              Encryption
            </p>
            <p className="mt-0.5 flex items-center gap-1.5">
              <Badge tone={vault.encrypted ? 'green' : 'amber'}>
                {vault.encrypted ? (
                  <>
                    <Lock size={9} /> Encrypted at rest
                  </>
                ) : (
                  'Plaintext'
                )}
              </Badge>
            </p>
          </div>
        </div>

        <Field label="Working tree" htmlFor="vault-root">
          <input
            id="vault-root"
            value={vault.root}
            readOnly
            className={cn(inputClass, 'mono text-[11px] text-[var(--text-muted)]')}
          />
        </Field>

        <Field
          label="Current remote (origin)"
          htmlFor="vault-remote-current"
          hint="Credentials in the URL are redacted before they reach the UI."
        >
          <input
            id="vault-remote-current"
            value={currentRemote || 'No remote configured'}
            readOnly
            className={cn(inputClass, 'mono text-[11px] text-[var(--text-muted)]')}
          />
        </Field>

        <Field
          label="New Git remote (origin)"
          htmlFor="vault-remote"
          hint="Leave empty to keep the current remote; a new URL replaces origin."
        >
          <input
            id="vault-remote"
            value={remote}
            onChange={event => {
              setError(null)
              setRemote(event.target.value)
            }}
            placeholder="git@github.com:acme-infra/pylora-vault.git"
            className={cn(inputClass, 'mono text-[12px]')}
            spellCheck={false}
          />
        </Field>

        <div className="flex items-center justify-between gap-4 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
          <div className="min-w-0">
            <p className="text-[12.5px] font-medium">
              {vault.encrypted ? 'Encryption at rest is enabled' : 'Encryption at rest is off'}
            </p>
            <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
              {vault.encrypted
                ? 'XChaCha20-Poly1305 per file, hybrid ML-KEM-1024 + X25519 key wrapping.'
                : 'Hostnames, ports and topology are readable on the Git remote.'}
            </p>
          </div>
          <Button
            variant={vault.encrypted ? 'secondary' : 'primary'}
            size="sm"
            className="shrink-0"
            onClick={() => {
              onClose()
              if (vault.locked) {
                if (vault.hasKeychainPassphrase) {
                  void (async () => {
                    const result = await run(api.unlockVaultFromKeychain())
                    if (!result) openVaultModal('unlock')
                  })()
                } else {
                  openVaultModal('unlock')
                }
              } else if (vault.encrypted) void run(api.lockVault())
              else openVaultModal('encrypt')
            }}
          >
            {vault.encrypted ? (
              <>
                <Lock size={13} />
                {vault.locked ? 'Unlock' : 'Lock now'}
              </>
            ) : (
              <>
                <KeyRound size={13} />
                Encrypt…
              </>
            )}
          </Button>
        </div>

        <div className="flex items-center justify-between gap-4 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
          <div className="min-w-0">
            <p className="text-[12.5px] font-medium">OS Keychain</p>
            <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
              {vault.hasKeychainPassphrase
                ? 'This vault’s passphrase is saved in your OS keychain and unlocks it on open.'
                : 'No passphrase saved — Pylora asks for the vault password on every unlock.'}
            </p>
          </div>
          {vault.hasKeychainPassphrase ? (
            <Button
              variant="secondary"
              size="sm"
              className="shrink-0"
              onClick={() => {
                void run(api.forgetVaultPassphrase())
              }}
            >
              <KeyRound size={13} />
              Forget saved passphrase
            </Button>
          ) : (
            <Badge tone="neutral" className="shrink-0">
              Not saved
            </Badge>
          )}
        </div>

        <div className="flex items-center justify-between rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
          <div>
            <p className="text-[12.5px] font-medium">Working tree</p>
            <p className={cn('mt-0.5 text-[11px]', toneClass(vault.workingTreeSummary === 'Working tree clean' ? 'success' : 'warning'))}>
              {vault.workingTreeSummary}
            </p>
          </div>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              void run(api.gitRefresh())
            }}
          >
            Refresh
          </Button>
        </div>
      </div>
    </Modal>
  )
}

/** Colour-coded rendering of one `git show` patch (the caller scrolls it). */
function DiffLines({ lines }: { lines: string[] }) {
  return (
    <>
      {lines.map((line, index) => (
        <div
          key={`${index}-${line.slice(0, 12)}`}
          className={cn(
            'mono whitespace-pre px-3 text-[10.5px] leading-[1.55]',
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
    </>
  )
}

function VaultGitModal({ onClose }: { onClose: () => void }) {
  const { snapshot, run, confirm } = useWorkspace()
  const inspector = snapshot.inspector
  const vault = snapshot.activeVault
  const inspected = inspector.gitCommits.find(
    commit => commit.hash === inspector.inspectedCommitHash,
  )

  // Scope the shared inspector state to the whole vault while this modal is
  // open, and hand it back to the selected connection on close.
  useEffect(() => {
    void run(api.gitSetScope('entire-vault'))
    return () => {
      void run(api.gitSetScope('selected-connection'))
    }
  }, [run])

  return (
    <Modal
      open
      onOpenChange={open => {
        if (!open) onClose()
      }}
      title={`${vault.name} · Git History`}
      description="Every vault change is a commit — review, sync and revert from here."
      icon={<History size={16} />}
      size="xl"
      footer={
        <Button variant="ghost" onClick={onClose}>
          Close
        </Button>
      }
    >
      <div className="space-y-3">
        <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              <GitBranch size={14} className="text-[var(--accent)]" />
              <span className="mono text-[12px]">{vault.branch}</span>
              <span className="text-[var(--text-muted)]">·</span>
              <span className="truncate text-[11px] text-[var(--text-muted)]">
                {vault.workingTreeSummary}
              </span>
            </div>
            <span
              className={cn(
                'h-1.5 w-1.5 rounded-full',
                vault.workingTreeSummary === 'Working tree clean'
                  ? 'bg-[var(--green)]'
                  : 'bg-[var(--amber)]',
              )}
            />
          </div>
          <p className="mono mt-1.5 truncate text-[10.5px] text-[var(--text-muted)]" title={vault.gitRemote}>
            {vault.gitRemote}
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

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex max-h-[440px] min-h-[320px] flex-col overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
            <div className="flex shrink-0 items-center justify-between border-b border-[var(--border-color)] px-3 py-2">
              <span className="text-[11px] font-semibold text-[var(--text-muted)]">
                Vault commits
              </span>
              <span className="mono text-[10px] text-[var(--text-muted)]">
                {inspector.gitCommits.length}
              </span>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto">
              {inspector.gitCommits.length > 0 ? (
                inspector.gitCommits.map(commit => {
                  const expanded = inspector.inspectedCommitHash === commit.hash
                  return (
                    <button
                      key={commit.hash}
                      type="button"
                      onClick={() => {
                        void run(api.gitInspectCommit(commit.hash))
                      }}
                      aria-pressed={expanded}
                      className={cn(
                        'flex w-full items-start gap-2.5 border-b border-[var(--border-color)]/60 px-3 py-2 text-left transition-colors last:border-b-0',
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
                        <span className="block truncate text-[12px] text-[var(--text-primary)]">
                          {commit.subject}
                        </span>
                        <span className="mt-0.5 flex items-center gap-1.5 text-[10px] text-[var(--text-muted)]">
                          <span className="mono">{commit.shortHash}</span>
                          <span>·</span>
                          <span className="truncate">{commit.author}</span>
                          <span>·</span>
                          <span className="shrink-0">{formatIsoTimestamp(commit.timestamp)}</span>
                        </span>
                      </span>
                    </button>
                  )
                })
              ) : (
                <p className="px-3 py-4 text-[11.5px] text-[var(--text-muted)]">
                  No commits in this vault yet.
                </p>
              )}
            </div>
          </div>

          <div className="flex max-h-[440px] min-h-[320px] flex-col overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)]">
            <div className="flex shrink-0 items-center justify-between border-b border-[var(--border-color)] px-3 py-2">
              <span className="mono text-[11px] text-[var(--text-muted)]">
                {inspected ? inspected.shortHash : 'Diff'}
              </span>
              {inspected ? (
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
                        await run(api.gitRevertCommit(inspected.hash))
                      },
                    })
                  }
                >
                  <Undo2 size={12} />
                  Revert
                </Button>
              ) : null}
            </div>
            <div className="min-h-0 flex-1 overflow-auto">
              {inspected ? (
                inspector.inspectedDiff.length > 0 ? (
                  <DiffLines lines={inspector.inspectedDiff} />
                ) : (
                  <div className="flex h-full items-center justify-center px-4 py-8 text-center">
                    <p className="text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                      This commit has no textual changes to show.
                    </p>
                  </div>
                )
              ) : (
                <div className="flex h-full flex-col items-center justify-center gap-1.5 px-4 py-8 text-center">
                  <GitCommitHorizontal size={18} className="text-[var(--text-muted)]" />
                  <p className="text-[12px] font-medium">Select a commit to inspect its diff</p>
                  <p className="max-w-[240px] text-[11px] leading-relaxed text-[var(--text-muted)]">
                    The colour-coded patch and its revert action appear here.
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </Modal>
  )
}

function SessionArtifactButtons({
  session,
  onOpen,
}: {
  session: SessionDto
  onOpen: (sessionId: string, artifact: 'log' | 'raw' | 'cast') => void
}) {
  return (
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
            'focus-ring mono inline-flex h-6 items-center gap-1 rounded border px-1.5 text-[10px] transition-colors',
            path
              ? 'border-[var(--border-color)] text-[var(--text-primary)] hover:border-[var(--accent-border)] hover:bg-[var(--bg-hover)]'
              : 'cursor-not-allowed border-transparent text-[var(--text-muted)] opacity-40',
          )}
        >
          <Icon size={10} />.{label}
        </button>
      ))}
      <span className="mono ml-auto max-w-[180px] truncate text-[9.5px] text-[var(--text-muted)]">
        {basename(session.logPath ?? session.rawPath ?? session.id)}
      </span>
    </div>
  )
}

function VaultLogsModal({ onClose }: { onClose: () => void }) {
  const { snapshot, run } = useWorkspace()
  const inspector = snapshot.inspector
  const sessions = inspector.allVaultSessions

  return (
    <Modal
      open
      onOpenChange={open => {
        if (!open) onClose()
      }}
      title={`${snapshot.activeVault.name} · Session Logs`}
      description="Every recording in this vault — raw PTY stream, clean transcript and asciicast."
      icon={<FileTerminal size={16} />}
      size="md"
      footer={
        <Button variant="ghost" onClick={onClose}>
          Close
        </Button>
      }
    >
      <div className="space-y-3">
        <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5 text-[11px] font-semibold text-[var(--text-muted)]">
              <FileTerminal size={12} />
              Log directory
            </span>
            <Badge tone="green">0600 · outside Git vaults</Badge>
          </div>
          <p className="mono mt-2 break-all text-[10.5px] leading-relaxed text-[var(--text-primary)]">
            {inspector.logDir}
          </p>
          <div className="mt-2 flex items-center justify-between gap-2">
            <span className="text-[10.5px] text-[var(--text-muted)]">
              Layout: {inspector.logLayout}
            </span>
            <Button
              variant="secondary"
              size="xs"
              onClick={() => {
                void run(api.openLogsFolder())
              }}
            >
              <ExternalLink size={12} />
              Open folder
            </Button>
          </div>
        </div>

        <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
          <div className="flex items-center justify-between border-b border-[var(--border-color)] px-3 py-2">
            <span className="text-[11px] font-semibold text-[var(--text-muted)]">
              Session recordings
            </span>
            <span className="mono text-[10px] text-[var(--text-muted)]">{sessions.length}</span>
          </div>
          {sessions.length > 0 ? (
            sessions.map(session => (
              <div
                key={session.id}
                className="border-b border-[var(--border-color)]/60 px-3 py-2 last:border-b-0"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="truncate text-[12px] font-medium">{session.connectionName}</p>
                    <p className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] text-[var(--text-muted)]">
                      <span>{formatTimestamp(session.startedAt)}</span>
                      <span>·</span>
                      <span>{formatDuration(session.durationMs)}</span>
                      <span>·</span>
                      <span className="mono">{formatBytes(session.sizeBytes)}</span>
                    </p>
                  </div>
                  <Badge
                    tone={
                      session.exitCode === 0 ? 'green' : session.exitCode === null ? 'neutral' : 'red'
                    }
                  >
                    {session.exitCode === null ? 'n/a' : `exit ${session.exitCode}`}
                  </Badge>
                </div>
                <SessionArtifactButtons
                  session={session}
                  onOpen={(sessionId, artifact) => {
                    void run(api.openSessionLog(sessionId, artifact))
                  }}
                />
              </div>
            ))
          ) : (
            <div className="px-3 py-5 text-center">
              <p className="text-[12px] font-medium">No sessions recorded yet</p>
              <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                Launch a logged connection; the raw PTY stream and clean transcript land here.
              </p>
            </div>
          )}
        </div>
      </div>
    </Modal>
  )
}

export function ConfirmDialog({
  options,
  onClose,
}: {
  options: ConfirmOptions | null
  onClose: () => void
}) {
  const { notify } = useWorkspace()
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    setSubmitting(false)
  }, [options])

  const runAction = async () => {
    if (!options) return
    setSubmitting(true)
    try {
      await options.action()
      onClose()
    } catch (error) {
      notify(error instanceof Error ? error.message : String(error), 'error')
    } finally {
      setSubmitting(false)
    }
  }

  const danger = options?.tone !== 'default'

  return (
    <Modal
      open={options !== null}
      onOpenChange={open => {
        if (!open) onClose()
      }}
      title={options?.title ?? ''}
      description={options?.description}
      icon={<TriangleAlert size={16} className={danger ? 'text-[var(--red)]' : undefined} />}
      size="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            variant={danger ? 'danger' : 'primary'}
            onClick={() => void runAction()}
            disabled={submitting}
          >
            {options?.confirmLabel ?? 'Confirm'}
          </Button>
        </>
      }
    >
      <p className="text-[12.5px] leading-relaxed text-[var(--text-muted)]">
        This action cannot be undone from Pylora, though the vault's Git history still records it.
      </p>
    </Modal>
  )
}
