import {
  ArrowDownToLine,
  Check,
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
  RotateCcw,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
  Undo2,
  Unlock,
} from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { api } from '@/lib/api'
import type {
  GitAuthMode,
  GitRemoteTestResult,
  GitSyncModeId,
  IdentityDto,
  SessionDto,
} from '@/lib/types'
import { basename, cn, formatBytes, formatDuration, formatIsoTimestamp, formatTimestamp, toneClass } from '@/lib/utils'
import { useWorkspace, type ConfirmOptions, type VaultModalKind } from '@/lib/workspace'
import { useI18n } from '@/i18n'
import { Badge, Button, Field, FormError, inputClass, Modal, Select, Switch } from '@/components/ui'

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
          Remember in system keychain
        </p>
        <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">{hint}</p>
      </div>
      <Switch
        checked={checked}
        onCheckedChange={onCheckedChange}
        label="Remember in system keychain"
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
  const [remoteUrl, setRemoteUrl] = useState('')
  const [remoteTest, setRemoteTest] = useState<GitRemoteTestResult | null>(null)
  const [testingRemote, setTestingRemote] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    return () => setPassword('')
  }, [])

  const testRemote = async () => {
    const url = remoteUrl.trim()
    if (!url) return
    setTestingRemote(true)
    try {
      setRemoteTest(await api.testGitRemote({ url }))
    } catch (cause) {
      setRemoteTest({
        ok: false,
        message: cause instanceof Error ? cause.message : String(cause),
      })
    } finally {
      setTestingRemote(false)
    }
  }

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
      if (!next) return
      if (remoteUrl.trim()) {
        const attached = await runCaptured(api.setGitRemote(remoteUrl.trim()))
        if (attached.error) {
          setError(
            `Vault created, but the remote could not be attached: ${attached.error} Connect it later from Vault Settings → Git Sync & Remote.`,
          )
          return
        }
      }
      onClose()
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
      description="A vault is a Git repository with one readable file per connection, folder or identity."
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

        <div className="space-y-2">
          <Field
            label="Git remote URL (optional)"
            htmlFor="vault-create-remote"
            hint="Create an empty private repo on GitHub/GitLab/Gitea first, then paste its SSH git@github.com:org/repo.git or HTTPS URL here. If set, it is attached as origin when the vault is created — you can connect, test, or change it any time later in Vault Settings → Git Sync & Remote."
          >
            <div className="flex items-center gap-2">
              <input
                id="vault-create-remote"
                value={remoteUrl}
                onChange={event => {
                  setRemoteTest(null)
                  setRemoteUrl(event.target.value)
                }}
                placeholder="git@github.com:acme-infra/pylora-vault.git"
                className={cn(inputClass, 'mono text-[12px]')}
                spellCheck={false}
              />
              <Button
                variant="secondary"
                size="sm"
                className="shrink-0"
                disabled={testingRemote || submitting || !remoteUrl.trim()}
                onClick={() => void testRemote()}
              >
                {testingRemote ? <Loader2 size={13} className="animate-spin" /> : null}
                Test
              </Button>
            </div>
          </Field>
          {remoteTest ? <RemoteTestLine result={remoteTest} /> : null}
        </div>

        <div className="flex items-center justify-between gap-4 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
          <div className="min-w-0">
            <p className="flex items-center gap-1.5 text-[12.5px] font-medium">
              <ShieldCheck size={14} className="text-[var(--accent)]" />
              Vault encryption
            </p>
            <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
              Every vault file is encrypted on its own; your password unlocks the vault.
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
              hint="Stores the passphrase in your system credential store — never passed on the command line."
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
      description="Uses Git over SSH or HTTPS so your existing keys, hardware keys and proxies work natively."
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
  const { t } = useI18n()
  const [mode, setMode] = useState<'password' | 'key-file'>('password')
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(true)
  const [secretKeyJson, setSecretKeyJson] = useState('')
  const [keyFileName, setKeyFileName] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [keychainSubmitting, setKeychainSubmitting] = useState(false)
  const [keySubmitting, setKeySubmitting] = useState(false)

  const submit = async () => {
    if (!password) {
      setError(t('unlock.passwordRequired'))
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

  const submitWithKey = async () => {
    if (!secretKeyJson.trim()) {
      setError(t('unlock.keyFileRequired'))
      return
    }
    setError(null)
    setKeySubmitting(true)
    const submitted = secretKeyJson
    setSecretKeyJson('')
    try {
      const { snapshot: next, error: failure } = await runCaptured(
        api.unlockVaultWithRecipient(submitted),
      )
      if (failure) {
        setError(failure)
        return
      }
      if (next) onClose()
    } finally {
      setKeySubmitting(false)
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

  const readKeyFile = (file: File | undefined) => {
    if (!file) return
    setError(null)
    file
      .text()
      .then(text => {
        setSecretKeyJson(text)
        setKeyFileName(file.name)
      })
      .catch((cause: unknown) => {
        setError(cause instanceof Error ? cause.message : String(cause))
      })
  }

  return (
    <Modal
      open
      onOpenChange={open => {
        if (!open) {
          setSecretKeyJson('')
          onClose()
        }
      }}
      title={t('modal.unlock.title', { name: snapshot.activeVault.name })}
      description={
        mode === 'key-file'
          ? t('unlock.keyFileDescription')
          : remember
            ? t('unlock.passwordDescription')
            : t('unlock.passwordDescriptionNoRemember')
      }
      icon={<Unlock size={16} />}
      size="sm"
      footer={
        <>
          {mode === 'password' && snapshot.activeVault.hasKeychainPassphrase ? (
            <Button
              variant="secondary"
              onClick={() => void unlockFromKeychain()}
              disabled={submitting || keychainSubmitting || keySubmitting}
            >
              {keychainSubmitting ? (
                <Loader2 size={14} className="animate-spin" />
              ) : (
                <KeyRound size={14} />
              )}
              {keychainSubmitting
                ? t('unlock.unlocking')
                : t('unlock.unlockWithKeychain')}
            </Button>
          ) : null}
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          {mode === 'key-file' ? (
            <SubmitButton
              submitting={keySubmitting}
              label={t('unlock.unlockWithKey')}
              busyLabel={t('unlock.unlockingWithKey')}
              icon={<KeyRound size={14} />}
              onClick={() => void submitWithKey()}
            />
          ) : (
            <SubmitButton
              submitting={submitting}
              label={t('unlock.unlockVault')}
              busyLabel={t('unlock.unlocking')}
              icon={<Unlock size={14} />}
              onClick={() => void submit()}
            />
          )}
        </>
      }
    >
      <div className="space-y-4">
        <FormError message={error} />

        <div
          role="tablist"
          aria-label={t('unlock.passwordTab')}
          className="flex items-center gap-0.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-0.5"
        >
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'password'}
            onClick={() => {
              setError(null)
              setMode('password')
            }}
            className={cn(
              'focus-ring h-8 flex-1 rounded px-2 text-[12px] font-medium transition-colors',
              mode === 'password'
                ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm'
                : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
            )}
          >
            {t('unlock.passwordTab')}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === 'key-file'}
            onClick={() => {
              setError(null)
              setMode('key-file')
            }}
            className={cn(
              'focus-ring h-8 flex-1 rounded px-2 text-[12px] font-medium transition-colors',
              mode === 'key-file'
                ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm'
                : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
            )}
          >
            {t('unlock.keyFileTab')}
          </button>
        </div>

        {mode === 'password' ? (
          <>
            <Field label={t('unlock.passwordTab')} htmlFor="unlock-password">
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
                  ? t('unlock.rememberKeychainReplaceHint')
                  : t('unlock.rememberKeychainHint')
              }
            />
            <p className="mono break-all rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2 text-[10.5px] leading-relaxed text-[var(--text-muted)]">
              {snapshot.activeVault.root}
            </p>
          </>
        ) : (
          <>
            <Field
              label={t('unlock.keyFileLabel')}
              htmlFor="unlock-key-file"
              hint={t('unlock.keyFileHint')}
            >
              <textarea
                id="unlock-key-file"
                value={secretKeyJson}
                onChange={event => {
                  setError(null)
                  setSecretKeyJson(event.target.value)
                }}
                placeholder={t('unlock.keyFilePlaceholder')}
                rows={5}
                spellCheck={false}
                className={cn(inputClass, 'mono h-auto py-2 text-[11.5px]')}
                autoFocus
              />
            </Field>
            <div className="flex flex-wrap items-center gap-2">
              <label className="focus-ring inline-flex h-7 cursor-pointer items-center gap-1.5 rounded-md border border-[var(--border-strong)] bg-[var(--surface-button)] px-2 text-[12px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)]">
                <KeyRound size={12} />
                {t('unlock.chooseKeyFile')}
                <input
                  type="file"
                  accept=".json,application/json,text/plain"
                  className="sr-only"
                  onChange={event => {
                    readKeyFile(event.target.files?.[0])
                    event.target.value = ''
                  }}
                />
              </label>
              <span className="min-w-0 truncate text-[11px] text-[var(--text-muted)]">
                {keyFileName ? t('unlock.keyFileLoaded', { name: keyFileName }) : ''}
              </span>
            </div>
            <p className="mono break-all rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2 text-[10.5px] leading-relaxed text-[var(--text-muted)]">
              {snapshot.activeVault.root}
            </p>
          </>
        )}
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
      description="Encrypt every vault file before it is pushed to the Git remote."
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

/** Inline ok/error line for a remote reachability probe. */
function RemoteTestLine({ result }: { result: GitRemoteTestResult }) {
  return (
    <p
      role="status"
      className={cn(
        'rounded-md border px-3 py-2 text-[11.5px] leading-relaxed',
        result.ok
          ? 'border-[var(--green-border)] bg-[var(--green-tint)] text-[var(--green)]'
          : 'border-[var(--red-border)] bg-[var(--red-tint)] text-[var(--red)]',
      )}
    >
      {result.ok ? 'Connected — ' : 'Connection failed — '}
      {result.message}
    </p>
  )
}

/** Step-by-step help for pointing a local-only vault at an empty repo. */
function GitRemoteSetupGuide() {
  return (
    <div className="rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
      <p className="text-[12px] font-medium">Setup guide</p>
      <ol className="mt-1.5 list-decimal space-y-1 pl-5 text-[11.5px] leading-relaxed text-[var(--text-muted)]">
        <li>Create an empty private repo on GitHub, GitLab or Gitea (no README or licence files).</li>
        <li>
          Copy the SSH <span className="mono">git@github.com:org/repo.git</span> or HTTPS URL.
        </li>
        <li>Choose authentication below.</li>
        <li>Test connection, then Connect &amp; Push.</li>
      </ol>
    </div>
  )
}

/** System-default vs SSH-key/personal-identity auth editor (overlay-only). */
function GitAuthFields({
  mode,
  onModeChange,
  personalIdentityId,
  onPersonalIdentityChange,
  identityFile,
  onIdentityFileChange,
  sshAgentRef,
  onSshAgentRefChange,
  personalIdentities,
}: {
  mode: GitAuthMode
  onModeChange: (mode: GitAuthMode) => void
  personalIdentityId: string
  onPersonalIdentityChange: (id: string) => void
  identityFile: string
  onIdentityFileChange: (value: string) => void
  sshAgentRef: string
  onSshAgentRefChange: (value: string) => void
  personalIdentities: IdentityDto[]
}) {
  const modes: { id: GitAuthMode; label: string; description: string }[] = [
    {
      id: 'system-default',
      label: 'System default',
      description: 'Uses ~/.ssh/config, your active ssh-agent / 1Password SSH agent, or Git credential helper.',
    },
    {
      id: 'ssh-key',
      label: 'SSH Key / Personal Identity',
      description: 'Pins one key or personal identity for this vault only.',
    },
  ]
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        {modes.map(option => {
          const selected = mode === option.id
          return (
            <button
              key={option.id}
              type="button"
              aria-pressed={selected}
              onClick={() => onModeChange(option.id)}
              className={cn(
                'focus-ring flex items-start gap-2.5 rounded-md border px-3 py-2.5 text-left transition-colors',
                selected
                  ? 'border-[var(--accent-border)] bg-[var(--accent-tint)]'
                  : 'border-[var(--border-color)] bg-[var(--bg-canvas)] hover:border-[var(--accent-border)]',
              )}
            >
              {selected ? (
                <Check size={14} className="mt-0.5 shrink-0 text-[var(--accent)]" />
              ) : (
                <KeyRound size={14} className="mt-0.5 shrink-0 text-[var(--text-muted)]" />
              )}
              <span className="min-w-0">
                <span className="block text-[12px] font-medium">{option.label}</span>
                <span className="mt-0.5 block text-[11px] leading-snug text-[var(--text-muted)]">
                  {option.description}
                </span>
              </span>
            </button>
          )
        })}
      </div>
      {mode === 'ssh-key' ? (
        <div className="space-y-3">
          <Field
            label="Personal identity"
            htmlFor="vault-git-auth-identity"
            hint="Resolved from your local personal identities; the key itself never enters the vault."
          >
            <Select
              id="vault-git-auth-identity"
              value={personalIdentityId}
              onValueChange={onPersonalIdentityChange}
              options={[
                { value: '', label: 'None — use the key path / ssh-agent ref below' },
                ...personalIdentities.map(identity => ({
                  value: identity.id,
                  label: `${identity.name} (${identity.authMethodLabel})`,
                })),
              ]}
            />
          </Field>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="SSH key path" htmlFor="vault-git-auth-key" hint="Optional when a personal identity is selected.">
              <input
                id="vault-git-auth-key"
                value={identityFile}
                onChange={event => onIdentityFileChange(event.target.value)}
                placeholder="~/.ssh/id_ed25519"
                className={cn(inputClass, 'mono text-[12px]')}
                spellCheck={false}
              />
            </Field>
            <Field label="SSH agent ref (optional)" htmlFor="vault-git-auth-agent">
              <input
                id="vault-git-auth-agent"
                value={sshAgentRef}
                onChange={event => onSshAgentRefChange(event.target.value)}
                placeholder="ssh-agent://key-name"
                className={cn(inputClass, 'mono text-[12px]')}
                spellCheck={false}
              />
            </Field>
          </div>
        </div>
      ) : null}
    </div>
  )
}

const GIT_SYNC_MODE_OPTIONS: { id: GitSyncModeId; label: string }[] = [
  { id: 'instant', label: 'Instant' },
  { id: 'manual', label: 'Manual' },
]

const GIT_AUTO_PULL_OPTIONS: { mins: number; label: string }[] = [
  { mins: 0, label: 'Off' },
  { mins: 1, label: '1m' },
  { mins: 5, label: '5m' },
  { mins: 15, label: '15m' },
  { mins: 60, label: '60m' },
]

function VaultSettingsDialog({ onClose }: { onClose: () => void }) {
  const { snapshot } = useWorkspace()
  // Remount when the active vault changes so form state from vault A can
  // never be saved into vault B.
  return <VaultSettingsDialogForm key={snapshot.activeVault.root} onClose={onClose} />
}

function VaultSettingsDialogForm({ onClose }: { onClose: () => void }) {
  const { snapshot, run, runCaptured, openVaultModal, confirm } = useWorkspace()
  const vault = snapshot.activeVault
  const hasRemote = vault.gitRemote !== '' && vault.gitRemote !== 'No remote configured'
  const currentRemote = hasRemote ? vault.gitRemote : ''

  const [error, setError] = useState<string | null>(null)
  const [showSetup, setShowSetup] = useState(false)
  const [remoteUrl, setRemoteUrl] = useState('')
  const [pushInitial, setPushInitial] = useState(true)
  const [testResult, setTestResult] = useState<GitRemoteTestResult | null>(null)
  const [testing, setTesting] = useState(false)
  const [configuredTest, setConfiguredTest] = useState<GitRemoteTestResult | null>(null)
  const [testingConfigured, setTestingConfigured] = useState(false)
  const [connecting, setConnecting] = useState(false)

  const [authMode, setAuthMode] = useState<GitAuthMode>(vault.gitAuth.mode)
  const [personalIdentityId, setPersonalIdentityId] = useState(vault.gitAuth.personalIdentityId ?? '')
  const [identityFile, setIdentityFile] = useState(vault.gitAuth.identityFile ?? '')
  const [sshAgentRef, setSshAgentRef] = useState(vault.gitAuth.sshAgentRef ?? '')
  const [savingAuth, setSavingAuth] = useState(false)

  const [syncMode, setSyncMode] = useState<GitSyncModeId>(vault.gitSyncMode)
  const [autoPullMins, setAutoPullMins] = useState(vault.gitAutoPullMins)

  const authPayload = (): {
    mode: GitAuthMode
    identityFile: string | null
    personalIdentityId: string | null
    sshAgentRef: string | null
  } =>
    authMode === 'system-default'
      ? { mode: 'system-default', identityFile: null, personalIdentityId: null, sshAgentRef: null }
      : {
          mode: 'ssh-key',
          identityFile: identityFile.trim() || null,
          personalIdentityId: personalIdentityId || null,
          sshAgentRef: sshAgentRef.trim() || null,
        }

  const authDirty =
    JSON.stringify(authPayload()) !==
    JSON.stringify({
      mode: vault.gitAuth.mode,
      identityFile: vault.gitAuth.identityFile,
      personalIdentityId: vault.gitAuth.personalIdentityId,
      sshAgentRef: vault.gitAuth.sshAgentRef,
    })

  const probe = async (url: string): Promise<GitRemoteTestResult> => {
    const auth = authPayload()
    try {
      return await api.testGitRemote({
        url,
        identityFile: auth.mode === 'ssh-key' ? auth.identityFile : null,
        personalIdentityId: auth.mode === 'ssh-key' ? auth.personalIdentityId : null,
      })
    } catch (cause) {
      return { ok: false, message: cause instanceof Error ? cause.message : String(cause) }
    }
  }

  const testSetupRemote = async () => {
    const url = remoteUrl.trim()
    if (!url) {
      setTestResult({ ok: false, message: 'Enter a remote URL first' })
      return
    }
    setTesting(true)
    try {
      setTestResult(await probe(url))
    } finally {
      setTesting(false)
    }
  }

  const testConfiguredRemote = async () => {
    setTestingConfigured(true)
    try {
      setConfiguredTest(await probe(currentRemote))
    } finally {
      setTestingConfigured(false)
    }
  }

  const saveAuth = async () => {
    setError(null)
    setSavingAuth(true)
    try {
      const result = await runCaptured(api.setVaultGitAuth(authPayload()))
      if (result.error) setError(result.error)
    } finally {
      setSavingAuth(false)
    }
  }

  const connectRemote = async () => {
    const url = remoteUrl.trim()
    if (!url) {
      setError('Enter the Git remote URL before connecting')
      return
    }
    setError(null)
    setConnecting(true)
    try {
      if (authDirty) {
        const saved = await runCaptured(api.setVaultGitAuth(authPayload()))
        if (saved.error) {
          setError(saved.error)
          return
        }
      }
      const connected = await runCaptured(api.connectGitRemote(url, pushInitial))
      if (connected.error) {
        setError(connected.error)
        return
      }
      setShowSetup(false)
      setRemoteUrl('')
      setTestResult(null)
    } finally {
      setConnecting(false)
    }
  }

  const saveSyncMode = (mode: GitSyncModeId) => {
    setSyncMode(mode)
    void run(api.updateVaultGitSync({ gitSyncMode: mode }))
  }

  const saveAutoPull = (mins: number) => {
    setAutoPullMins(mins)
    void run(api.updateVaultGitSync({ gitAutoPullMins: mins }))
  }

  const authFields = (
    <GitAuthFields
      mode={authMode}
      onModeChange={setAuthMode}
      personalIdentityId={personalIdentityId}
      onPersonalIdentityChange={setPersonalIdentityId}
      identityFile={identityFile}
      onIdentityFileChange={setIdentityFile}
      sshAgentRef={sshAgentRef}
      onSshAgentRefChange={setSshAgentRef}
      personalIdentities={snapshot.identities.personalIdentities}
    />
  )

  const setupPanel = (
    <div className="space-y-3 rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-3 py-3">
      <GitRemoteSetupGuide />
      <Field
        label="Remote URL (origin)"
        htmlFor="vault-git-remote-url"
        hint="Credentials in the URL are redacted before they reach the UI."
      >
        <input
          id="vault-git-remote-url"
          value={remoteUrl}
          onChange={event => {
            setError(null)
            setTestResult(null)
            setRemoteUrl(event.target.value)
          }}
          placeholder="git@github.com:acme-infra/pylora-vault.git"
          className={cn(inputClass, 'mono text-[12px]')}
          spellCheck={false}
        />
      </Field>
      <div>
        <p className="text-xs font-medium text-[var(--text-muted)]">Git Authentication</p>
        <p className="mb-2 mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
          Stored only on this machine — never committed to Git.
        </p>
        {authFields}
      </div>
      <label className="flex cursor-pointer items-center gap-2 text-[12.5px]">
        <input
          type="checkbox"
          checked={pushInitial}
          onChange={event => setPushInitial(event.target.checked)}
          className="h-4 w-4 accent-[var(--accent)]"
        />
        Push initial commit
      </label>
      {testResult ? <RemoteTestLine result={testResult} /> : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          disabled={testing || connecting || !remoteUrl.trim()}
          onClick={() => void testSetupRemote()}
        >
          {testing ? <Loader2 size={13} className="animate-spin" /> : null}
          Test connection
        </Button>
        <Button
          variant="primary"
          size="sm"
          disabled={connecting || testing || !remoteUrl.trim() || vault.locked}
          onClick={() => void connectRemote()}
        >
          {connecting ? <Loader2 size={13} className="animate-spin" /> : <GitBranch size={13} />}
          {connecting ? 'Connecting…' : 'Connect Remote'}
        </Button>
        {vault.locked ? (
          <span className="text-[11px] text-[var(--text-muted)]">Unlock the vault to connect a remote.</span>
        ) : null}
      </div>
    </div>
  )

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
        <Button variant="ghost" onClick={onClose}>
          Close
        </Button>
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

        <section className="space-y-3">
          <h3 className="flex items-center gap-1.5 text-[13px] font-semibold">
            <GitBranch size={14} className="text-[var(--accent)]" />
            Git Sync &amp; Remote
          </h3>

          {hasRemote ? (
            <div className="space-y-3 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="mono min-w-0 flex-1 truncate text-[12px]" title={currentRemote}>
                  {currentRemote}
                </span>
                <Badge tone="green">Connected</Badge>
                <Badge tone={vault.workingTreeSummary === 'Working tree clean' ? 'neutral' : 'amber'}>
                  {vault.workingTreeSummary}
                </Badge>
              </div>
              {configuredTest ? <RemoteTestLine result={configuredTest} /> : null}
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    void run(api.gitSyncNow())
                  }}
                >
                  <RefreshCcw size={13} />
                  Sync now
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={testingConfigured}
                  onClick={() => void testConfiguredRemote()}
                >
                  {testingConfigured ? <Loader2 size={13} className="animate-spin" /> : null}
                  Test
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  aria-expanded={showSetup}
                  onClick={() => setShowSetup(open => !open)}
                >
                  Change remote
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  className="text-[var(--red)] hover:bg-[var(--red-tint)]"
                  disabled={vault.locked}
                  onClick={() =>
                    confirm({
                      title: 'Disconnect Git remote?',
                      description:
                        'Origin is removed from this vault. The vault stays on this machine and remains fully usable local-only; reconnect any time from Vault Settings.',
                      confirmLabel: 'Disconnect',
                      tone: 'danger',
                      action: async () => {
                        await run(api.removeGitRemote())
                      },
                    })
                  }
                >
                  Disconnect
                </Button>
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-dashed border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-3">
              <p className="min-w-0 text-[12.5px]">
                <span className="font-medium">Local-only vault</span>
                <span className="block text-[11.5px] text-[var(--text-muted)]">
                  Not connected to a Git remote — nothing syncs until you connect one.
                </span>
              </p>
              <Button
                variant="primary"
                size="sm"
                className="shrink-0"
                aria-expanded={showSetup}
                onClick={() => setShowSetup(open => !open)}
              >
                <GitBranch size={13} />
                Connect Git Remote…
              </Button>
            </div>
          )}

          {showSetup ? setupPanel : null}

          {hasRemote && !showSetup ? (
            <div className="space-y-3 rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-3 py-3">
              <div>
                <p className="text-[12.5px] font-medium">Git Authentication</p>
                <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                  Stored only on this machine — never committed to Git.
                </p>
              </div>
              {authFields}
              <div className="flex items-center justify-end">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={!authDirty || savingAuth}
                  onClick={() => void saveAuth()}
                >
                  {savingAuth ? <Loader2 size={13} className="animate-spin" /> : null}
                  {savingAuth ? 'Saving…' : 'Save authentication'}
                </Button>
              </div>
            </div>
          ) : null}

          <div className="space-y-3 rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-3 py-3">
            <div>
              <p className="text-[12.5px] font-medium">Per-Vault Sync Settings</p>
              <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                Saved to <span className="mono">vault.json</span> for this vault only — teammates
                keep their own choices locally. Every edit is committed locally either way.
              </p>
            </div>
            <div>
              <p className="text-xs font-medium text-[var(--text-muted)]">Sync mode</p>
              <div className="mt-1.5 grid grid-cols-2 gap-2">
                {GIT_SYNC_MODE_OPTIONS.map(option => {
                  const selected = syncMode === option.id
                  return (
                    <button
                      key={option.id}
                      type="button"
                      disabled={vault.locked}
                      aria-pressed={selected}
                      onClick={() => saveSyncMode(option.id)}
                      className={cn(
                        'focus-ring flex items-center gap-2 rounded-md border px-3 py-2 text-left text-[12px] font-medium transition-colors disabled:opacity-50',
                        selected
                          ? 'border-[var(--accent-border)] bg-[var(--accent-tint)]'
                          : 'border-[var(--border-color)] bg-[var(--bg-canvas)] hover:border-[var(--accent-border)]',
                      )}
                    >
                      {selected ? (
                        <Check size={13} className="shrink-0 text-[var(--accent)]" />
                      ) : (
                        <GitBranch size={13} className="shrink-0 text-[var(--text-muted)]" />
                      )}
                      {option.label}
                    </button>
                  )
                })}
              </div>
              <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                Instant pulls and pushes right after every vault edit; Manual only syncs when you
                press Sync.
              </p>
            </div>
            <div>
              <p className="text-xs font-medium text-[var(--text-muted)]">Auto-pull interval</p>
              <div className="mt-1.5 flex items-center gap-0.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-0.5">
                {GIT_AUTO_PULL_OPTIONS.map(option => (
                  <button
                    key={option.mins}
                    type="button"
                    disabled={vault.locked}
                    aria-pressed={autoPullMins === option.mins}
                    onClick={() => saveAutoPull(option.mins)}
                    className={cn(
                      'focus-ring h-8 flex-1 rounded px-2 text-[11.5px] font-medium transition-colors disabled:opacity-50',
                      autoPullMins === option.mins
                        ? 'bg-[var(--bg-surface)] text-[var(--text-primary)]'
                        : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
                    )}
                  >
                    {option.label}
                  </button>
                ))}
              </div>
            </div>
            {vault.locked ? (
              <p className="text-[11px] text-[var(--text-muted)]">
                Unlock the vault to change sync settings.
              </p>
            ) : null}
          </div>
        </section>

        <div className="flex items-center justify-between gap-4 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
          <div className="min-w-0">
            <p className="text-[12.5px] font-medium">
              {vault.encrypted ? 'Encryption at rest is enabled' : 'Encryption at rest is off'}
            </p>
            <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
              {vault.encrypted
                ? 'Every vault file is encrypted on its own and protected for the Git remote.'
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
                <div className="flex items-center gap-1">
                  <Button
                    variant="ghost"
                    size="xs"
                    className="text-[var(--amber)] hover:bg-[var(--amber-tint)]"
                    onClick={() =>
                      confirm({
                        title: `Restore entire vault to ${inspected.shortHash}?`,
                        description:
                          'Pylora creates a new commit that restores the entire vault to its exact state at this commit. History is never rewritten, so the restore stays auditable.',
                        confirmLabel: 'Restore vault',
                        tone: 'danger',
                        action: async () => {
                          await run(api.gitRestoreVaultToCommit(inspected.hash))
                        },
                      })
                    }
                  >
                    <RotateCcw size={12} />
                    Restore vault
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
                          await run(api.gitRevertCommit(inspected.hash))
                        },
                      })
                    }
                  >
                    <Undo2 size={12} />
                    Revert
                  </Button>
                </div>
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
          title={path ?? `No .${label} artefact`}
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
      description="Every recording in this vault — raw output, readable transcript and replay."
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
            <Badge tone="green">Private · outside Git vaults</Badge>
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
                Launch a logged connection; the raw output and readable transcript land here.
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
