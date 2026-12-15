import * as Popover from '@radix-ui/react-popover'
import * as Tabs from '@radix-ui/react-tabs'
import {
  Check,
  ChevronDown,
  Fingerprint,
  KeyRound,
  Loader2,
  Pencil,
  Plus,
  Search,
  Trash2,
  TriangleAlert,
  UserRound,
  X,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '@/lib/api'
import type { IdentityDto, SaveIdentityInput } from '@/lib/types'
import { cn } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import {
  Badge,
  Button,
  Field,
  FormError,
  IconButton,
  inputClass,
  Modal,
  Select,
  Switch,
} from '@/components/ui'
import SecretBrowser from '@/components/SecretBrowser'

type IdentityTab = 'vault' | 'personal'

const AUTH_OPTIONS = [
  { value: 'ssh-key', label: 'SSH Key' },
  { value: 'password', label: 'Password' },
  { value: 'ssh-agent', label: 'SSH Agent' },
]

function LocalIdentityPicker({
  value,
  onChange,
  personalIdentities,
  ariaLabel,
  className,
}: {
  value: string
  onChange: (value: string) => void
  personalIdentities: IdentityDto[]
  ariaLabel: string
  className?: string
}) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const selected = personalIdentities.find(personal => personal.id === value)
  const normalizedQuery = query.trim().toLowerCase()
  const filtered = normalizedQuery
    ? personalIdentities.filter(personal =>
        [personal.name, personal.username, personal.authMethodLabel, personal.secretRef].some(
          field => field.toLowerCase().includes(normalizedQuery),
        ),
      )
    : personalIdentities

  const choose = (next: string) => {
    onChange(next)
    setOpen(false)
    setQuery('')
  }

  return (
    <Popover.Root
      open={open}
      onOpenChange={next => {
        setOpen(next)
        if (!next) setQuery('')
      }}
    >
      <Popover.Trigger asChild>
        <button
          type="button"
          aria-label={ariaLabel}
          className={cn(
            inputClass,
            'flex h-6 cursor-pointer items-center justify-between gap-2 text-left',
            className,
          )}
        >
          <span className="min-w-0 flex-1 truncate">
            {selected ? selected.name : 'No linked local identity'}
          </span>
          <ChevronDown size={12} className="shrink-0 text-[var(--text-muted)]" />
        </button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          align="start"
          sideOffset={4}
          aria-label={ariaLabel}
          className="z-[90] w-[280px] max-w-[calc(100vw-2rem)] rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-1.5 shadow-[var(--shadow-panel)] outline-none"
        >
          <div className="relative mb-1.5">
            <Search
              size={13}
              className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
            />
            <input
              autoFocus
              value={query}
              onChange={event => setQuery(event.target.value)}
              placeholder="Search local identities…"
              aria-label="Search local identities"
              className="h-8 w-full rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] pl-7 pr-2 text-[12px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)] focus:border-[var(--accent)]"
            />
          </div>
          <div className="max-h-[240px] overflow-y-auto">
            <button
              type="button"
              onClick={() => choose('')}
              className="flex h-7 w-full items-center justify-between gap-2 rounded-sm px-2 text-left text-[12px] text-[var(--text-primary)] outline-none hover:bg-[var(--bg-hover)]"
            >
              <span className="truncate text-[var(--text-muted)]">No linked local identity</span>
              {value === '' ? <Check size={13} className="shrink-0 text-[var(--accent)]" /> : null}
            </button>
            {filtered.map(personal => (
              <button
                key={personal.id}
                type="button"
                onClick={() => choose(personal.id)}
                className="flex w-full items-center justify-between gap-2 rounded-sm px-2 py-1.5 text-left outline-none hover:bg-[var(--bg-hover)]"
              >
                <span className="min-w-0">
                  <span className="block truncate text-[12px] font-medium text-[var(--text-primary)]">
                    {personal.name}
                  </span>
                  <span className="mono block truncate text-[10px] text-[var(--text-muted)]">
                    {personal.username} · {personal.authMethodLabel} · {personal.secretRef}
                  </span>
                </span>
                {value === personal.id ? (
                  <Check size={13} className="shrink-0 text-[var(--accent)]" />
                ) : null}
              </button>
            ))}
            {filtered.length === 0 ? (
              <p className="px-2 py-2 text-[11px] leading-snug text-[var(--text-muted)]">
                No local identities match &lsquo;{query.trim()}&rsquo;.
              </p>
            ) : null}
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}

export default function IdentitiesModal({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { snapshot, run, runCaptured, confirm } = useWorkspace()
  const [tab, setTab] = useState<IdentityTab>('vault')
  const [editing, setEditing] = useState<IdentityDto | null>(null)
  const [formOpen, setFormOpen] = useState(false)
  const [name, setName] = useState('')
  const [authMethod, setAuthMethod] = useState('ssh-key')
  const [username, setUsername] = useState('')
  const [secretRef, setSecretRef] = useState('')
  const [identityFile, setIdentityFile] = useState('')
  const [shareBindings, setShareBindings] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  // Vault identity awaiting a local-identity link prompt (just created).
  const [pendingLink, setPendingLink] = useState<IdentityDto | null>(null)
  const [pendingLinkPersonalId, setPendingLinkPersonalId] = useState('')
  // Vault identity to auto-link once a new personal identity is created.
  const [linkAfterCreate, setLinkAfterCreate] = useState<IdentityDto | null>(null)

  const resetForm = () => {
    setEditing(null)
    setFormOpen(false)
    setPendingLink(null)
    setPendingLinkPersonalId('')
    setLinkAfterCreate(null)
    setName('')
    setAuthMethod('ssh-key')
    setUsername('')
    setSecretRef('')
    setIdentityFile('')
    setShareBindings(true)
    setError(null)
    setSubmitting(false)
  }

  useEffect(() => {
    if (open) {
      setTab('vault')
      resetForm()
    }
  }, [open])

  const startAdd = () => {
    resetForm()
    // A new vault identity is a per-user slot by default: each teammate
    // supplies their own auth method and bindings via a linked local identity.
    setShareBindings(tab !== 'vault')
    setFormOpen(true)
  }

  const startCreateLocalFor = (shared: IdentityDto) => {
    resetForm()
    setLinkAfterCreate(shared)
    setTab('personal')
    setFormOpen(true)
    setName(`${shared.name}-local`)
    setAuthMethod(shared.authMethod)
  }

  const startEdit = (identity: IdentityDto) => {
    setPendingLink(null)
    setLinkAfterCreate(null)
    setEditing(identity)
    setFormOpen(true)
    setError(null)
    setName(identity.name)
    setAuthMethod(identity.authMethod)
    setUsername(identity.username === '—' ? '' : identity.username)
    setSecretRef(identity.secretRef === '—' ? '' : identity.secretRef)
    setIdentityFile(identity.identityFile === '—' ? '' : identity.identityFile)
    setShareBindings(identity.shareBindings)
  }

  // Field visibility follows the auth method: a password identity has no key
  // file, and an agent identity resolves both the key and the secret from the
  // agent itself. Hidden fields are submitted as `null` so a stale value from a
  // previous auth method can never be written into the vault.
  const isVaultForm = !(editing?.personal ?? tab === 'personal')
  // A per-user vault slot (`shareBindings: false`) stores no bindings in Git:
  // auth method, username, secret ref and key file come from each teammate's
  // linked local identity instead.
  const hideSharedFields = isVaultForm && !shareBindings
  const showsIdentityFile = authMethod !== 'password' && authMethod !== 'ssh-agent'
  const showsSecretRef = authMethod !== 'ssh-agent'

  const submit = async () => {
    if (!name.trim()) {
      setError('Identity name cannot be empty')
      return
    }
    setError(null)
    const personal = editing?.personal ?? tab === 'personal'
    const payload: SaveIdentityInput = {
      id: editing?.id ?? null,
      name: name.trim(),
      authMethod: hideSharedFields ? 'ssh-key' : authMethod,
      shareBindings,
      username: hideSharedFields ? null : username.trim() || null,
      secretRef: hideSharedFields ? null : showsSecretRef ? secretRef.trim() || null : null,
      identityFile: hideSharedFields
        ? null
        : showsIdentityFile
          ? identityFile.trim() || null
          : null,
      personal,
    }
    const isNewVaultIdentity = !editing && tab === 'vault'
    const vaultIdsBefore = new Set(snapshot.identities.vaultIdentities.map(item => item.id))
    const personalIdsBefore = new Set(
      snapshot.identities.personalIdentities.map(item => item.id),
    )
    const vaultToLinkAfterCreate = linkAfterCreate
    setSubmitting(true)
    try {
      const { snapshot: next, error: failure } = await runCaptured(api.saveIdentity(payload))
      if (failure) {
        setError(failure)
        return
      }
      if (next) {
        resetForm()
        if (isNewVaultIdentity) {
          const created = next.identities.vaultIdentities.find(
            item => !vaultIdsBefore.has(item.id),
          )
          if (created && !created.shareBindings) {
            setPendingLink(created)
            setPendingLinkPersonalId(next.identities.personalIdentities[0]?.id ?? '')
          }
        }
        if (vaultToLinkAfterCreate && personal && !editing) {
          const createdPersonal = next.identities.personalIdentities.find(
            item => !personalIdsBefore.has(item.id),
          )
          if (createdPersonal) {
            await run(api.linkVaultIdentity(vaultToLinkAfterCreate.id, createdPersonal.id))
          }
        }
      }
    } finally {
      setSubmitting(false)
    }
  }

  const identities = tab === 'vault' ? snapshot.identities.vaultIdentities : snapshot.identities.personalIdentities
  const unboundCount = snapshot.identities.vaultIdentities.filter(
    identity => !identity.shareBindings && !identity.linkedPersonalIdentityId,
  ).length

  const remove = (identity: IdentityDto) => {
    confirm({
      title: `Delete identity '${identity.name}'?`,
      description: identity.personal
        ? 'This personal identity is removed from your owner-only local store. Connections that link it fall back to their shared bindings.'
        : 'The shared identity is removed from this vault and committed to Git. Local links fall back gracefully.',
      confirmLabel: 'Delete identity',
      tone: 'danger',
      action: async () => {
        if (editing?.id === identity.id) resetForm()
        await run(api.deleteIdentity(identity.id, identity.personal))
      },
    })
  }

  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title="Identities"
      description={snapshot.identities.summary}
      icon={<KeyRound size={16} />}
      size="lg"
      footer={
        <>
          <p className="mr-auto text-[10.5px] text-[var(--text-muted)]">
            Personal identities are stored locally with owner-only permissions and never pushed.
          </p>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            Close
          </Button>
        </>
      }
    >
      <Tabs.Root
        value={tab}
        onValueChange={value => {
          setTab(value as IdentityTab)
          resetForm()
        }}
      >
        <div className="flex items-center justify-between gap-3">
          <Tabs.List className="flex items-center gap-0.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-0.5">
            <Tabs.Trigger
              value="vault"
              className="focus-ring h-7 rounded px-2.5 text-[11.5px] font-medium text-[var(--text-muted)] data-[state=active]:bg-[var(--bg-surface)] data-[state=active]:text-[var(--text-primary)]"
            >
              Vault Identities
              <span className="mono ml-1.5 text-[9.5px] opacity-70">
                {snapshot.identities.vaultIdentities.length}
              </span>
              {unboundCount > 0 ? (
                <span
                  className="ml-1.5 inline-flex"
                  title={`${unboundCount} vault ${unboundCount === 1 ? 'identity needs' : 'identities need'} a local identity link`}
                >
                  <TriangleAlert size={12} className="text-[var(--amber)]" />
                </span>
              ) : null}
            </Tabs.Trigger>
            <Tabs.Trigger
              value="personal"
              className="focus-ring h-7 rounded px-2.5 text-[11.5px] font-medium text-[var(--text-muted)] data-[state=active]:bg-[var(--bg-surface)] data-[state=active]:text-[var(--text-primary)]"
            >
              Personal (Local)
              <span className="mono ml-1.5 text-[9.5px] opacity-70">
                {snapshot.identities.personalIdentities.length}
              </span>
            </Tabs.Trigger>
          </Tabs.List>
          <Button variant="secondary" size="sm" onClick={startAdd}>
            <Plus size={13} />
            Add identity
          </Button>
        </div>

        {formOpen ? (
          <div className="mt-3 rounded-lg border border-[var(--accent-border)] bg-[var(--bg-canvas)] p-3">
            <div className="flex items-center justify-between">
              <p className="flex items-center gap-2 text-[12.5px] font-semibold">
                {editing?.personal ?? tab === 'personal' ? (
                  <Fingerprint size={14} className="text-[var(--accent)]" />
                ) : (
                  <KeyRound size={14} className="text-[var(--accent)]" />
                )}
                {editing ? `Edit ${editing.name}` : 'New identity'}
              </p>
              <IconButton size="xs" label="Close identity editor" onClick={resetForm}>
                <X size={14} />
              </IconButton>
            </div>
            <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
              {error ? (
                <div className="sm:col-span-2">
                  <FormError message={error} />
                </div>
              ) : null}
              <Field label="Name" htmlFor="identity-name">
                <input
                  id="identity-name"
                  value={name}
                  onChange={event => {
                    setError(null)
                    setName(event.target.value)
                  }}
                  placeholder="prod-deploy-key"
                  className={inputClass}
                  autoFocus
                />
              </Field>
              {isVaultForm ? (
                <div className="flex items-center justify-between gap-3 rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-3 py-2">
                  <div className="min-w-0">
                    <p className="text-[12px] font-medium">Share reference</p>
                    <p className="mt-0.5 text-[10.5px] leading-snug text-[var(--text-muted)]">
                      Share this secret reference with team members in Git (never the secret
                      value).
                    </p>
                  </div>
                  <Switch
                    checked={shareBindings}
                    onCheckedChange={setShareBindings}
                    label="Share secret reference"
                  />
                </div>
              ) : null}
              {hideSharedFields ? (
                <p className="text-[11px] leading-snug text-[var(--text-muted)] sm:col-span-2">
                  Each teammate links their own local identity (with their own auth method,
                  username, and key/secret).
                </p>
              ) : null}
              {!hideSharedFields ? (
              <Field label="Auth method" htmlFor="identity-auth">
                <Select
                  id="identity-auth"
                  value={authMethod}
                  onValueChange={value => {
                    setError(null)
                    setAuthMethod(value)
                  }}
                  options={AUTH_OPTIONS}
                />
              </Field>
              ) : null}
              {!hideSharedFields ? (
              <Field label="Username" htmlFor="identity-username">
                <input
                  id="identity-username"
                  value={username}
                  onChange={event => {
                    setError(null)
                    setUsername(event.target.value)
                  }}
                  placeholder="deploy"
                  className={inputClass}
                  spellCheck={false}
                />
              </Field>
              ) : null}
              {!hideSharedFields && showsSecretRef ? (
                <Field
                  label={authMethod === 'ssh-key' ? 'Passphrase secret ref' : 'Secret ref'}
                  htmlFor="identity-secret"
                  hint={
                    authMethod === 'ssh-key'
                      ? 'Optional — op://, keepassxc://, keychain://'
                      : 'op://, keepassxc://, keychain://, ssh-agent://'
                  }
                >
                  <div className="flex items-center gap-1.5">
                    <input
                      id="identity-secret"
                      value={secretRef}
                      onChange={event => {
                        setError(null)
                        setSecretRef(event.target.value)
                      }}
                      placeholder="op://acme-infra/prod-deploy-key"
                      className={cn(inputClass, 'mono min-w-0 flex-1 text-[12px]')}
                      spellCheck={false}
                    />
                    <SecretBrowser
                      currentRef={secretRef}
                      onSelect={reference => {
                        setError(null)
                        setSecretRef(reference)
                      }}
                    />
                  </div>
                </Field>
              ) : null}
              {!hideSharedFields && showsIdentityFile ? (
                <Field label="Identity file" htmlFor="identity-file">
                  <input
                    id="identity-file"
                    value={identityFile}
                    onChange={event => {
                      setError(null)
                      setIdentityFile(event.target.value)
                    }}
                    placeholder="~/.ssh/acme_prod"
                    className={cn(inputClass, 'mono text-[12px]')}
                    spellCheck={false}
                  />
                </Field>
              ) : null}
            </div>
            <div className="mt-3 flex items-center justify-end gap-2">
              <Button variant="ghost" size="xs" onClick={resetForm}>
                Cancel
              </Button>
              <Button
                variant="primary"
                size="xs"
                onClick={() => void submit()}
                disabled={!name.trim() || submitting}
              >
                {submitting ? (
                  <Loader2 size={12} className="animate-spin" />
                ) : editing ? (
                  <Pencil size={12} />
                ) : (
                  <Plus size={12} />
                )}
                {submitting ? 'Saving…' : editing ? 'Save identity' : 'Add identity'}
              </Button>
            </div>
          </div>
        ) : null}

        {pendingLink && !formOpen ? (
          <div className="mt-3 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-tint)] p-3">
            <p className="flex items-center gap-2 text-[12.5px] font-semibold">
              <Fingerprint size={14} className="text-[var(--accent)]" />
              Link a local identity to &lsquo;{pendingLink.name}&rsquo;?
            </p>
            <p className="mt-1 text-[11.5px] leading-relaxed text-[var(--text-muted)]">
              The link is stored only in your local overlay (never in Git). Each teammate links
              their own personal identity to this shared vault identity.
            </p>
            <div className="mt-2 flex flex-wrap items-center gap-1.5">
              <LocalIdentityPicker
                value={pendingLinkPersonalId}
                onChange={setPendingLinkPersonalId}
                personalIdentities={snapshot.identities.personalIdentities}
                ariaLabel={`Local identity to link to ${pendingLink.name}`}
                className="h-7 min-w-[180px] flex-1"
              />
              <Button
                variant="primary"
                size="xs"
                disabled={!pendingLinkPersonalId}
                onClick={() => {
                  const vaultId = pendingLink.id
                  const personalId = pendingLinkPersonalId
                  setPendingLink(null)
                  void run(api.linkVaultIdentity(vaultId, personalId || null))
                }}
              >
                Link
              </Button>
              <Button
                variant="secondary"
                size="xs"
                onClick={() => startCreateLocalFor(pendingLink)}
              >
                <Plus size={12} />
                Create new local identity
              </Button>
              <Button variant="ghost" size="xs" onClick={() => setPendingLink(null)}>
                Skip for now
              </Button>
            </div>
          </div>
        ) : null}

        <div className="mt-3">
          <div className="overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)]">
            {identities.length > 0 ? (
              identities.map(identity => (
                <div
                  key={identity.id}
                  className="flex items-start gap-3 border-b border-[var(--border-color)]/60 px-3 py-2.5 last:border-b-0 hover:bg-[var(--bg-hover)]"
                >
                  <span
                    className={cn(
                      'mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border',
                      identity.personal
                        ? 'border-[var(--green-border)] bg-[var(--green-tint)] text-[var(--green)]'
                        : 'border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]',
                    )}
                  >
                    {identity.personal ? <UserRound size={14} /> : <KeyRound size={14} />}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <span className="truncate text-[12.5px] font-medium">{identity.name}</span>
                      {!identity.personal &&
                      !identity.shareBindings &&
                      !identity.linkedPersonalIdentityId ? (
                        <Badge>Per-user</Badge>
                      ) : (
                        <Badge tone={identity.personal ? 'green' : 'accent'}>
                          {identity.authMethodLabel}
                        </Badge>
                      )}
                      {identity.shareBindings ? <Badge>shared</Badge> : null}
                      {identity.hasLocalOverride ? (
                        <Badge tone="amber">local link</Badge>
                      ) : null}
                      {identity.linkedPersonalIdentity ? (
                        <Badge tone="neutral">
                          <Fingerprint size={9} />
                          {identity.linkedPersonalIdentity}
                        </Badge>
                      ) : null}
                    </div>
                    <div className="mono mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[10.5px] text-[var(--text-muted)]">
                      <span>user: {identity.username}</span>
                      <span className="truncate">key: {identity.identityFile}</span>
                      <span className="truncate">secret: {identity.secretRef}</span>
                    </div>
                    {!identity.personal ? (
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                        <span className="text-[10.5px] font-medium text-[var(--text-muted)]">
                          Local identity
                        </span>
                        <LocalIdentityPicker
                          value={identity.linkedPersonalIdentityId ?? ''}
                          onChange={value => {
                            void run(api.linkVaultIdentity(identity.id, value || null))
                          }}
                          personalIdentities={snapshot.identities.personalIdentities}
                          ariaLabel={`Local identity for ${identity.name}`}
                          className="h-6 min-w-[160px] text-[11px]"
                        />
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => startCreateLocalFor(identity)}
                        >
                          <Plus size={11} />
                          New local
                        </Button>
                        {!identity.shareBindings && !identity.linkedPersonalIdentityId ? (
                          <Badge tone="amber">Needs local identity</Badge>
                        ) : null}
                      </div>
                    ) : null}
                    {identity.hasLocalOverride ? (
                      <p className="mono mt-0.5 truncate text-[10px] text-[var(--green)]">
                        resolves as {identity.resolvedUsername} · {identity.resolvedIdentityFile}
                      </p>
                    ) : null}
                  </div>
                  <div className="flex shrink-0 items-center gap-0.5">
                    <IconButton size="xs" label={`Edit ${identity.name}`} onClick={() => startEdit(identity)}>
                      <Pencil size={13} />
                    </IconButton>
                    <IconButton
                      size="xs"
                      label={`Delete ${identity.name}`}
                      className="hover:bg-[var(--red-tint)] hover:text-[var(--red)]"
                      onClick={() => remove(identity)}
                    >
                      <Trash2 size={13} />
                    </IconButton>
                  </div>
                </div>
              ))
            ) : (
              <div className="flex flex-col items-center gap-1.5 px-4 py-8 text-center">
                <KeyRound size={20} className="text-[var(--text-muted)]" />
                <p className="text-[12.5px] font-medium">
                  {tab === 'vault' ? 'No vault identities yet' : 'No personal identities yet'}
                </p>
                <p className="max-w-sm text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                  {tab === 'vault'
                    ? 'Shared identities carry username, key and secret-reference bindings that every teammate can reuse.'
                    : 'Personal identities hold your own usernames, key paths, and password-manager references (never plaintext secrets). They stay in your local 0600 store and never enter Git.'}
                </p>
                <Button variant="secondary" size="xs" onClick={startAdd}>
                  <Plus size={12} />
                  Add identity
                </Button>
              </div>
            )}
          </div>
        </div>
      </Tabs.Root>
    </Modal>
  )
}
