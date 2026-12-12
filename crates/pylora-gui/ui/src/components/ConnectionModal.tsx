import { KeyRound, Loader2, Pencil, Plus, ShieldCheck, X } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '@/lib/api'
import type { ConnectionDto, IdentityDto, ProtocolId, SaveConnectionInput } from '@/lib/types'
import { cn } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { Button, Field, FormError, inputClass, Modal, Select, Switch } from '@/components/ui'
import SecretBrowser from '@/components/SecretBrowser'
import VaultFolderPicker from '@/components/VaultFolderPicker'

export interface ConnectionEditorState {
  connection: ConnectionDto | null
  folderId: string | null
}

/** How the connection authenticates; replaces the flat field list. */
type AuthMode = 'identity' | 'ssh-key' | 'ssh-agent' | 'password'

const AUTH_MODES: { id: AuthMode; label: string }[] = [
  { id: 'identity', label: 'Identity' },
  { id: 'ssh-key', label: 'SSH Key' },
  { id: 'ssh-agent', label: 'SSH Agent' },
  { id: 'password', label: 'Password' },
]

interface FormState {
  name: string
  protocol: ProtocolId
  host: string
  port: string
  folderId: string
  vaultRoot: string
  username: string
  identityId: string
  secretRef: string
  identityFile: string
  tags: string[]
  tagInput: string
  loggingEnabled: boolean
}

function defaultPort(protocol: ProtocolId): number {
  return protocol === 'rdp' ? 3389 : protocol === 'vnc' ? 5900 : 22
}

function protocolId(protocol: string): ProtocolId {
  const lower = protocol.toLowerCase()
  return lower === 'rdp' || lower === 'vnc' ? lower : 'ssh'
}

/** Mode an existing connection uses, so editing lands on the right panel. */
function authModeFor(connection: ConnectionDto): AuthMode {
  if (connection.identityId) return 'identity'
  if (connection.authMethod === 'ssh-agent') return 'ssh-agent'
  if (connection.authMethod === 'password') return 'password'
  return 'ssh-key'
}

export default function ConnectionModal({
  editor,
  onClose,
}: {
  editor: ConnectionEditorState | null
  onClose: () => void
}) {
  const { snapshot, runCaptured, openIdentities } = useWorkspace()
  const editing = editor?.connection ?? null
  const fallbackUser = snapshot.currentOsUser ?? 'root'
  const [authMode, setAuthMode] = useState<AuthMode>('ssh-key')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [form, setForm] = useState<FormState>({
    name: '',
    protocol: 'ssh',
    host: '',
    port: '22',
    folderId: '',
    vaultRoot: '',
    username: '',
    identityId: '',
    secretRef: '',
    identityFile: '',
    tags: [],
    tagInput: '',
    loggingEnabled: true,
  })

  useEffect(() => {
    if (!editor) return
    setError(null)
    setSubmitting(false)
    const connection = editor.connection
    if (connection) {
      setAuthMode(authModeFor(connection))
      setForm({
        name: connection.name,
        protocol: protocolId(connection.protocol),
        host: connection.host === '[locked]' ? '' : connection.host,
        port: String(connection.port),
        folderId: connection.folderId ?? '',
        vaultRoot: snapshot.activeVault.root,
        username: connection.username ?? '',
        identityId: connection.identityId ?? '',
        secretRef: connection.secretRef ?? '',
        identityFile: connection.identityFile === '[locked]' ? '' : (connection.identityFile ?? ''),
        tags: [...connection.tags],
        tagInput: '',
        loggingEnabled: connection.loggingEnabled,
      })
    } else {
      setAuthMode('ssh-key')
      setForm({
        name: '',
        protocol: 'ssh',
        host: '',
        port: '22',
        folderId: editor.folderId ?? '',
        vaultRoot: snapshot.activeVault.root,
        username: snapshot.currentOsUser ?? '',
        identityId: '',
        secretRef: '',
        identityFile: '',
        tags: [],
        tagInput: '',
        loggingEnabled: snapshot.settings.defaultLogging,
      })
    }
  }, [editor, snapshot.settings.defaultLogging, snapshot.currentOsUser])

  const update = <K extends keyof FormState>(key: K, value: FormState[K]) => {
    setError(null)
    setForm(current => ({ ...current, [key]: value }))
  }

  const addTag = (raw: string) => {
    const tag = raw.trim()
    if (!tag) return
    setForm(current => {
      const exists = current.tags.some(row => row.toLowerCase() === tag.toLowerCase())
      if (exists) return { ...current, tagInput: '' }
      return { ...current, tags: [...current.tags, tag], tagInput: '' }
    })
  }

  const removeTag = (tag: string) => {
    setForm(current => ({ ...current, tags: current.tags.filter(row => row !== tag) }))
  }

  const identityOptions = [
    { value: '', label: 'No identity' },
    ...snapshot.identities.vaultIdentities.map(identity => ({
      value: identity.id,
      label: `Vault · ${identity.name}`,
    })),
    ...snapshot.identities.personalIdentities.map(identity => ({
      value: identity.id,
      label: `Personal · ${identity.name}`,
    })),
  ]

  const selectedIdentity: IdentityDto | undefined = form.identityId
    ? [...snapshot.identities.vaultIdentities, ...snapshot.identities.personalIdentities].find(
        identity => identity.id === form.identityId,
      )
    : undefined

  const submit = async () => {
    setError(null)
    const name = form.name.trim()
    const host = form.host.trim()
    if (!name) {
      setError('Connection name cannot be empty')
      return
    }
    if (!host) {
      setError('Host cannot be empty')
      return
    }
    if (authMode === 'identity' && !form.identityId) {
      setError('Select an identity or choose another authentication mode')
      return
    }
    const rawPort = form.port.trim()
    const port = rawPort ? Number.parseInt(rawPort, 10) : defaultPort(form.protocol)
    if (!Number.isFinite(port) || port < 1 || port > 65535) {
      setError('Port must be between 1 and 65535')
      return
    }
    // An identity owns username, secret ref and key file, so the connection
    // only carries the link — a stale local username would silently override
    // the identity's own username at launch time.
    const credentials =
      authMode === 'identity'
        ? {
            username: null,
            authMethod: 'shared-identity',
            identityId: form.identityId || null,
            secretRef: null,
            identityFile: null,
          }
        : authMode === 'ssh-key'
          ? {
              username: form.username.trim() || null,
              authMethod: 'ssh-key',
              identityId: null,
              secretRef: form.secretRef.trim() || null,
              identityFile: form.identityFile.trim() || null,
            }
          : authMode === 'ssh-agent'
            ? {
                username: form.username.trim() || null,
                authMethod: 'ssh-agent',
                identityId: null,
                secretRef: null,
                identityFile: null,
              }
            : {
                username: form.username.trim() || null,
                authMethod: 'password',
                identityId: null,
                secretRef: form.secretRef.trim() || null,
                identityFile: null,
              }
    // A chip still sitting in the tag input was typed, not abandoned: commit it
    // on submit so clicking the footer button never drops it.
    const pendingTag = form.tagInput.trim()
    const tags =
      pendingTag && !form.tags.some(tag => tag.toLowerCase() === pendingTag.toLowerCase())
        ? [...form.tags, pendingTag]
        : [...form.tags]
    const payload: SaveConnectionInput = {
      id: editing?.id ?? null,
      name,
      protocol: form.protocol,
      host,
      port,
      folderId: form.folderId || null,
      vaultRoot: form.vaultRoot || null,
      tags,
      loggingEnabled: form.loggingEnabled,
      // `jump_host` is no longer editable, but existing vaults keep their value.
      jumpHost:
        editing && editing.jumpHost && editing.jumpHost !== '[locked]' ? editing.jumpHost : null,
      ...credentials,
    }
    setSubmitting(true)
    try {
      const result = await runCaptured(api.saveConnection(payload))
      if (result.error) {
        setError(result.error)
        return
      }
      if (result.snapshot) onClose()
    } finally {
      setSubmitting(false)
    }
  }

  const usernameField = (
    <Field
      label="Username"
      htmlFor="connection-username"
      hint={`Templates like {{ user }} resolve through the local overlay. Defaults to ${fallbackUser}.`}
    >
      <input
        id="connection-username"
        value={form.username}
        onChange={event => update('username', event.target.value)}
        placeholder={fallbackUser}
        className={inputClass}
        spellCheck={false}
      />
    </Field>
  )

  const secretRefField = (label: string, placeholder: string) => (
    <Field
      label={label}
      htmlFor="connection-secret"
      hint="op://, keychain://, ssh-agent:// — reference only, never a value."
    >
      <div className="flex items-center gap-1.5">
        <input
          id="connection-secret"
          value={form.secretRef}
          onChange={event => update('secretRef', event.target.value)}
          placeholder={placeholder}
          className={cn(inputClass, 'mono min-w-0 flex-1 text-[12px]')}
          spellCheck={false}
        />
        <SecretBrowser
          currentRef={form.secretRef}
          onSelect={reference => update('secretRef', reference)}
        />
      </div>
    </Field>
  )

  return (
    <Modal
      open={editor !== null}
      onOpenChange={open => {
        if (!open) onClose()
      }}
      title={editing ? `Edit ${editing.name}` : 'New Connection'}
      description={
        editing
          ? 'Changes are written as one canonical JSON file and committed to this vault.'
          : 'Add an SSH, RDP or VNC target. Secrets stay as references — never plaintext.'
      }
      icon={editing ? <Pencil size={15} /> : <Plus size={16} />}
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="primary" onClick={() => void submit()} disabled={submitting}>
            {submitting ? (
              <Loader2 size={14} className="animate-spin" />
            ) : editing ? (
              <Pencil size={14} />
            ) : (
              <Plus size={14} />
            )}
            {submitting ? 'Saving…' : editing ? 'Save changes' : 'Create connection'}
          </Button>
        </>
      }
    >
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        {error ? (
          <div className="sm:col-span-2">
            <FormError message={error} />
          </div>
        ) : null}

        <Field label="Name" htmlFor="connection-name" className="sm:col-span-2">
          <input
            id="connection-name"
            value={form.name}
            onChange={event => update('name', event.target.value)}
            placeholder="prod-bastion-1"
            className={inputClass}
            autoFocus
          />
        </Field>

        <Field label="Protocol" htmlFor="connection-protocol">
          <Select
            id="connection-protocol"
            value={form.protocol}
            onValueChange={value => {
              const protocol = protocolId(value)
              setForm(current => ({
                ...current,
                protocol,
                port:
                  current.port === '' || current.port === String(defaultPort(current.protocol))
                    ? String(defaultPort(protocol))
                    : current.port,
              }))
            }}
            options={[
              { value: 'ssh', label: 'SSH' },
              { value: 'rdp', label: 'RDP' },
              { value: 'vnc', label: 'VNC' },
            ]}
          />
        </Field>

        <Field label="Port" htmlFor="connection-port" hint="Defaults by protocol when left blank.">
          <input
            id="connection-port"
            type="number"
            min={1}
            max={65535}
            value={form.port}
            onChange={event => update('port', event.target.value)}
            className={inputClass}
          />
        </Field>

        <Field label="Host" htmlFor="connection-host">
          <input
            id="connection-host"
            value={form.host}
            onChange={event => update('host', event.target.value)}
            placeholder="bastion1.acme.internal"
            className={inputClass}
            spellCheck={false}
          />
        </Field>

        <Field label="Folder" htmlFor="connection-folder">
          <VaultFolderPicker
            id="connection-folder"
            value={{
              vaultRoot: form.vaultRoot || snapshot.activeVault.root,
              folderId: form.folderId || null,
            }}
            onChange={next => {
              setError(null)
              setForm(current => ({
                ...current,
                vaultRoot: next.vaultRoot,
                folderId: next.folderId ?? '',
              }))
            }}
            vaultTrees={snapshot.vaultFolderTrees}
            disabled={submitting}
          />
        </Field>

        <div className="sm:col-span-2">
          <p className="mb-1.5 text-xs font-medium text-[var(--text-muted)]">Authentication mode</p>
          <div
            role="tablist"
            aria-label="Authentication mode"
            className="flex items-center gap-0.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-0.5"
          >
            {AUTH_MODES.map(mode => (
              <button
                key={mode.id}
                type="button"
                role="tab"
                aria-selected={authMode === mode.id}
                onClick={() => {
                  setError(null)
                  setAuthMode(mode.id)
                }}
                className={cn(
                  'focus-ring h-8 flex-1 rounded px-2 text-[12px] font-medium transition-colors',
                  authMode === mode.id
                    ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
                )}
              >
                {mode.label}
              </button>
            ))}
          </div>
        </div>

        {authMode === 'identity' ? (
          <>
            <Field
              label="Identity"
              htmlFor="connection-identity"
              className="sm:col-span-2"
              hint="The connection borrows this identity's credentials; members bind their own copy locally."
            >
              <Select
                id="connection-identity"
                value={form.identityId}
                onValueChange={value => update('identityId', value)}
                options={identityOptions}
              />
            </Field>
            <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5 sm:col-span-2">
              {selectedIdentity ? (
                <div className="space-y-1.5">
                  <p className="flex items-center gap-1.5 text-[12px] font-semibold">
                    <KeyRound size={12} className="text-[var(--accent)]" />
                    {selectedIdentity.name}
                    <span className="font-normal text-[var(--text-muted)]">
                      · {selectedIdentity.authMethodLabel}
                    </span>
                  </p>
                  <p className="mono break-all text-[11px] text-[var(--text-muted)]">
                    user {selectedIdentity.resolvedUsername}
                  </p>
                  {selectedIdentity.resolvedSecretRef !== '—' ? (
                    <p className="mono flex items-start gap-1.5 break-all text-[11px] text-[var(--amber)]">
                      <ShieldCheck size={11} className="mt-0.5 shrink-0" />
                      {selectedIdentity.resolvedSecretRef}
                    </p>
                  ) : null}
                  {selectedIdentity.resolvedIdentityFile !== '—' ? (
                    <p className="mono break-all text-[11px] text-[var(--text-muted)]">
                      {selectedIdentity.resolvedIdentityFile}
                    </p>
                  ) : null}
                </div>
              ) : (
                <div className="space-y-2">
                  <p className="text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                    Pick a shared or personal identity to borrow its username, key file and secret
                    reference.
                  </p>
                  {identityOptions.length <= 1 ? (
                    <Button
                      variant="secondary"
                      size="xs"
                      onClick={() => {
                        onClose()
                        openIdentities()
                      }}
                    >
                      <Plus size={12} />
                      Manage Identities
                    </Button>
                  ) : null}
                </div>
              )}
            </div>
          </>
        ) : null}

        {authMode === 'ssh-key' ? (
          <>
            {usernameField}
            <Field
              label="Identity file"
              htmlFor="connection-key"
              hint="Path on this machine only."
            >
              <input
                id="connection-key"
                value={form.identityFile}
                onChange={event => update('identityFile', event.target.value)}
                placeholder="~/.ssh/id_ed25519"
                className={inputClass}
                spellCheck={false}
              />
            </Field>
            <div className="sm:col-span-2">
              {secretRefField('Key passphrase (optional)', 'op://acme-infra/prod-key/passphrase')}
            </div>
          </>
        ) : null}

        {authMode === 'ssh-agent' ? (
          <>
            {usernameField}
            <p className="self-end rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2 text-[11px] leading-snug text-[var(--text-muted)]">
              Keys are offered by <span className="mono">ssh-agent</span> — no secret reference or
              key file is stored on the connection.
            </p>
          </>
        ) : null}

        {authMode === 'password' ? (
          <>
            {usernameField}
            <div className="sm:col-span-2">
              {secretRefField('Secret ref', 'op://acme-infra/prod-bastion/password')}
            </div>
          </>
        ) : null}

        <div className="sm:col-span-2">
          <p className="mb-1.5 text-xs font-medium text-[var(--text-muted)]">Tags</p>
          <div className="flex min-h-9 flex-wrap items-center gap-1.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-2 py-1.5">
            {form.tags.map(tag => (
              <span
                key={tag}
                className="flex items-center gap-1 rounded-md border border-[var(--border-color)] bg-[var(--bg-surface)] px-2 py-0.5 text-xs"
              >
                {tag}
                <button
                  type="button"
                  onClick={() => removeTag(tag)}
                  aria-label={`Remove tag ${tag}`}
                  className="focus-ring rounded text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                >
                  <X size={11} />
                </button>
              </span>
            ))}
            <input
              id="connection-tags"
              value={form.tagInput}
              onChange={event => update('tagInput', event.target.value)}
              onKeyDown={event => {
                if (event.key === 'Enter' || event.key === ',' || event.key === ' ') {
                  event.preventDefault()
                  addTag(form.tagInput)
                  return
                }
                if (event.key === 'Backspace' && form.tagInput === '' && form.tags.length > 0) {
                  event.preventDefault()
                  removeTag(form.tags[form.tags.length - 1])
                }
              }}
              onBlur={() => addTag(form.tagInput)}
              placeholder={form.tags.length === 0 ? 'prod, bastion' : 'Add tag…'}
              aria-label="Add tag"
              className="min-w-[96px] flex-1 bg-transparent text-[13px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
            />
          </div>
          <p className="mt-1.5 text-[11px] leading-snug text-[var(--text-muted)]">
            Enter, Space or a comma adds a chip; Backspace removes the last one.
          </p>
        </div>

        <div className="flex items-center justify-between gap-4 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5 sm:col-span-2">
          <div className="min-w-0">
            <p className="text-[12.5px] font-medium">Session logging</p>
            <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
              Capture the raw PTY stream and a clean VT100 transcript outside the vault.
            </p>
          </div>
          <Switch
            checked={form.loggingEnabled}
            onCheckedChange={value => update('loggingEnabled', value)}
            label="Session logging"
          />
        </div>
      </div>
    </Modal>
  )
}
