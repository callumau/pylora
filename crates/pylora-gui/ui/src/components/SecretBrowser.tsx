/**
 * Live secret-record browser for the identity and connection forms.
 *
 * The catalog comes straight from a password-manager CLI over
 * `list_secret_items`, which only ever returns names, vault/group labels and a
 * reference base. Choosing an item plus an attribute inserts the finished
 * reference (`op://vault/item/password`) into the form — no value is fetched,
 * displayed or stored.
 */

import { Check, Loader2, RefreshCw, Search, ShieldCheck, X } from 'lucide-react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { api } from '@/lib/api'
import type { SecretCatalogItemDto } from '@/lib/types'
import { cn } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { Button, inputClass, Modal } from '@/components/ui'

const SCHEMES = [
  { id: 'op', label: '1Password (op)' },
  { id: 'bw', label: 'Bitwarden (bw)' },
  { id: 'pass', label: 'pass' },
  { id: 'ssh-agent', label: 'SSH Agent' },
  { id: 'keeper', label: 'Keeper' },
  { id: 'protonpass', label: 'Proton Pass' },
  { id: 'dashlane', label: 'Dashlane' },
  { id: 'doppler', label: 'Doppler' },
  { id: 'infisical', label: 'Infisical' },
  { id: 'keepassxc', label: 'KeePassXC' },
]

const ATTRIBUTES = [
  { id: 'password', label: 'password' },
  { id: 'private-key', label: 'private key' },
  { id: 'passphrase', label: 'passphrase' },
  { id: 'username', label: 'username' },
  { id: 'custom', label: 'Custom…' },
] as const

type AttributeId = (typeof ATTRIBUTES)[number]['id']

/** Providers whose references carry a trailing attribute/field segment. */
function takesAttribute(scheme: string): boolean {
  return (
    scheme === 'op' ||
    scheme === 'bw' ||
    scheme === 'keeper' ||
    scheme === 'protonpass' ||
    scheme === 'dashlane'
  )
}

function defaultAttribute(item: SecretCatalogItemDto): AttributeId {
  const raw = item.defaultAttribute.toLowerCase()
  if (raw === 'private_key' || raw === 'private key') return 'private-key'
  if (raw === 'username') return 'username'
  if (raw === 'passphrase') return 'passphrase'
  return 'password'
}

/** Provider-specific name of the selected attribute (`private key` vs `private_key`). */
function attributeSegment(scheme: string, attribute: AttributeId, custom: string): string {
  switch (attribute) {
    case 'private-key':
      return scheme === 'bw' ? 'private_key' : 'private key'
    case 'custom':
      return custom.trim()
    default:
      return attribute
  }
}

function buildReference(
  item: SecretCatalogItemDto,
  scheme: string,
  attribute: AttributeId,
  custom: string,
): string {
  if (!takesAttribute(scheme)) return item.secretRef
  const segment = attributeSegment(scheme, attribute, custom)
  return segment ? `${item.secretRef}/${segment}` : item.secretRef
}

function schemeFromReference(reference: string): string | null {
  const scheme = reference.split('://')[0]
  return SCHEMES.some(row => row.id === scheme) ? scheme : null
}

export default function SecretBrowser({
  currentRef,
  onSelect,
}: {
  currentRef: string
  onSelect: (reference: string) => void
}) {
  const { snapshot } = useWorkspace()
  const activeSchemes = useMemo(() => {
    const activeIds = new Set(
      snapshot.providers.items
        .filter(provider => provider.tone === 'success' || provider.tone === 'warning')
        .map(provider => provider.scheme.replace(/:\/\/$/, '')),
    )
    const currentScheme = schemeFromReference(currentRef)
    return SCHEMES.filter(row => activeIds.has(row.id) || row.id === currentScheme)
  }, [snapshot.providers.items, currentRef])

  const [open, setOpen] = useState(false)
  const [scheme, setScheme] = useState(
    () => schemeFromReference(currentRef) ?? activeSchemes[0]?.id ?? '',
  )
  const [items, setItems] = useState<SecretCatalogItemDto[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState<SecretCatalogItemDto | null>(null)
  const [attribute, setAttribute] = useState<AttributeId>('password')
  const [custom, setCustom] = useState('')
  const [kdbxPath, setKdbxPath] = useState('')
  const [kdbxEntry, setKdbxEntry] = useState('')
  const listRef = useRef<HTMLDivElement | null>(null)
  const loadSeqRef = useRef(0)

  useEffect(() => {
    if (!open) return
    if (activeSchemes.length === 0) {
      setScheme('')
      return
    }
    if (!activeSchemes.some(row => row.id === scheme)) {
      setScheme(schemeFromReference(currentRef) ?? activeSchemes[0].id)
    }
  }, [open, activeSchemes, scheme, currentRef])

  const load = useCallback(async (nextScheme: string) => {
    const seq = ++loadSeqRef.current
    if (!nextScheme || nextScheme === 'keepassxc') {
      setItems([])
      setError(null)
      setLoading(false)
      return
    }
    setItems([])
    setLoading(true)
    setError(null)
    try {
      const catalog = await api.listSecretItems(nextScheme)
      if (loadSeqRef.current !== seq) return
      setItems(catalog)
    } catch (cause) {
      if (loadSeqRef.current !== seq) return
      setItems([])
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      if (loadSeqRef.current === seq) {
        setLoading(false)
      }
    }
  }, [])

  useEffect(() => {
    if (!open || !scheme) return
    void load(scheme)
  }, [open, scheme, load])

  useEffect(() => {
    if (!open) return
    setSelected(null)
    setQuery('')
    setCustom('')
    setAttribute('password')
  }, [open, scheme])

  useEffect(() => {
    if (!open || scheme !== 'keepassxc') return
    if (currentRef.startsWith('keepassxc://')) {
      const [path = '', entry = ''] = currentRef
        .slice('keepassxc://'.length)
        .split('#')
      setKdbxPath(path)
      setKdbxEntry(entry)
    } else {
      setKdbxPath('')
      setKdbxEntry('')
    }
  }, [open, scheme, currentRef])

  useEffect(() => {
    if (listRef.current) {
      listRef.current.scrollTop = 0
    }
  }, [query, scheme])

  const filtered = useMemo(() => {
    const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean)
    if (tokens.length === 0) return items
    const matches = items.filter(item => {
      const refWithoutScheme = item.secretRef.replace(/^[a-z0-9+-]+:\/\//i, '')
      const haystack = `${item.itemName} ${item.vaultOrGroup} ${refWithoutScheme}`.toLowerCase()
      return tokens.every(token => haystack.includes(token))
    })
    return matches.sort((a, b) => {
      const aName = a.itemName.toLowerCase()
      const bName = b.itemName.toLowerCase()
      const aInName = tokens.every(token => aName.includes(token))
      const bInName = tokens.every(token => bName.includes(token))
      if (aInName !== bInName) return aInName ? -1 : 1
      return aName.localeCompare(bName)
    })
  }, [items, query])

  const reference =
    scheme === 'keepassxc'
      ? kdbxPath.trim() && kdbxEntry.trim() && !kdbxPath.trim().startsWith('-') && !kdbxEntry.trim().startsWith('-')
        ? `keepassxc://${kdbxPath.trim()}#${kdbxEntry.trim()}`
        : null
      : selected
        ? buildReference(selected, scheme, attribute, custom)
        : null

  return (
    <>
      <Button
        variant="secondary"
        size="xs"
        title="Browse live secret records"
        onClick={() => setOpen(true)}
      >
        <ShieldCheck size={12} />
        Browse…
      </Button>
      <Modal
        open={open}
        onOpenChange={setOpen}
        title="Browse Secret Records"
        description="Pick a record and attribute to insert its reference — the value never leaves the provider."
        icon={<ShieldCheck size={16} />}
        size="md"
        footer={
          <>
            <code
              className="mono mr-auto min-w-0 truncate rounded border border-[var(--border-color)] bg-[var(--bg-canvas)] px-1.5 py-1 text-[10px] text-[var(--text-muted)]"
              title={reference ?? 'Pick a record first'}
            >
              {reference ?? 'Pick a record first'}
            </code>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!reference}
              onClick={() => {
                if (!reference) return
                onSelect(reference)
                setOpen(false)
              }}
            >
              Use reference
            </Button>
          </>
        }
      >
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center gap-1">
            {activeSchemes.length > 0 ? (
              activeSchemes.map(row => (
                <button
                  key={row.id}
                  type="button"
                  onClick={() => setScheme(row.id)}
                  className={cn(
                    'focus-ring h-7 shrink-0 whitespace-nowrap rounded px-2 text-[11.5px] font-medium transition-colors',
                    scheme === row.id
                      ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-sm'
                      : 'text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]',
                  )}
                >
                  {row.label}
                </button>
              ))
            ) : (
              <span className="text-[11.5px] text-[var(--text-muted)]">
                No active secret providers detected — check Settings → Secret Providers.
              </span>
            )}
            {scheme ? (
              <button
                type="button"
                onClick={() => void load(scheme)}
                aria-label="Refresh secret catalogue"
                title="Refresh"
                className="ml-auto flex h-7 w-7 shrink-0 items-center justify-center rounded text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
              >
                {loading ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
              </button>
            ) : null}
          </div>

          {scheme === 'keepassxc' ? (
            <div className="space-y-2.5">
              <div className="space-y-1">
                <label
                  htmlFor="secret-browser-kdbx-path"
                  className="block text-[11.5px] font-medium text-[var(--text-primary)]"
                >
                  Database path
                </label>
                <input
                  id="secret-browser-kdbx-path"
                  value={kdbxPath}
                  onChange={event => setKdbxPath(event.target.value)}
                  placeholder="~/vaults/infra.kdbx"
                  className={cn(inputClass, 'mono text-[12px]')}
                  spellCheck={false}
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="secret-browser-kdbx-entry"
                  className="block text-[11.5px] font-medium text-[var(--text-primary)]"
                >
                  Entry path
                </label>
                <input
                  id="secret-browser-kdbx-entry"
                  value={kdbxEntry}
                  onChange={event => setKdbxEntry(event.target.value)}
                  placeholder="Bastions/prod-bastion-1"
                  className={cn(inputClass, 'mono text-[12px]')}
                  spellCheck={false}
                />
              </div>
              <p className="text-[10.5px] leading-snug text-[var(--text-muted)]">
                KeePassXC CLI resolves entries by database file and entry path
                (keepassxc://&lt;db_path&gt;#&lt;entry&gt;). Neither field may start with '-'.
              </p>
            </div>
          ) : (
          <>
          <div className="relative">
            <Search
              size={12}
              className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-muted)]"
            />
            <input
              autoFocus
              value={query}
              onChange={event => setQuery(event.target.value)}
              placeholder="Filter vault, item or reference…"
              aria-label="Filter secret records"
              className={cn(inputClass, 'h-8 pl-7 pr-16 text-[12px]')}
              spellCheck={false}
            />
            <div className="absolute right-2 top-1/2 flex -translate-y-1/2 items-center gap-1">
              {items.length > 0 ? (
                <span className="mono text-[10px] text-[var(--text-muted)]">
                  {query.trim() ? `${filtered.length}/${items.length}` : items.length}
                </span>
              ) : null}
              {query ? (
                <button
                  type="button"
                  onClick={() => setQuery('')}
                  aria-label="Clear filter"
                  className="rounded p-0.5 text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
                >
                  <X size={12} />
                </button>
              ) : null}
            </div>
          </div>

          <div
            ref={listRef}
            className="max-h-[300px] overflow-y-auto rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] p-1"
          >
            {loading && items.length === 0 ? (
              <div className="flex items-center justify-center gap-2 px-3 py-8 text-[11.5px] text-[var(--text-muted)]">
                <Loader2 size={13} className="animate-spin text-[var(--accent)]" />
                Reading the {scheme} catalogue…
              </div>
            ) : filtered.length > 0 ? (
              filtered.map((item, index) => {
                const active =
                  selected?.secretRef === item.secretRef &&
                  selected?.itemName === item.itemName &&
                  selected?.vaultOrGroup === item.vaultOrGroup
                return (
                  <button
                    key={`${item.scheme}-${item.vaultOrGroup}-${item.itemName}-${item.secretRef}-${index}`}
                    type="button"
                    onClick={() => {
                      setSelected(item)
                      setAttribute(defaultAttribute(item))
                      setCustom('')
                    }}
                    className={cn(
                      'flex h-9 w-full items-center gap-2 rounded-sm px-2 text-left transition-colors',
                      active
                        ? 'bg-[var(--accent-tint)] text-[var(--text-primary)]'
                        : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]',
                    )}
                  >
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[12px] font-medium">
                        {item.itemName}
                      </span>
                      <span className="mono block truncate text-[9.5px] text-[var(--text-muted)]">
                        {item.vaultOrGroup ? `${item.vaultOrGroup} · ` : ''}
                        {item.secretRef}
                      </span>
                    </span>
                    {active ? <Check size={13} className="shrink-0 text-[var(--accent)]" /> : null}
                  </button>
                )
              })
            ) : (
              <div className="px-3 py-6 text-center">
                <p className="text-[12px] font-medium">
                  {error ? 'Provider unavailable' : items.length === 0 ? 'No records' : 'No matches'}
                </p>
                <p className="mt-1 text-[11px] leading-relaxed text-[var(--text-muted)]">
                  {error ??
                    (items.length === 0
                      ? `The ${scheme} CLI returned nothing. Unlock it, or type the reference manually.`
                      : 'Adjust the filter to see more records.')}
                </p>
              </div>
            )}
          </div>
          </>
          )}

          {scheme === 'keepassxc' ? null : takesAttribute(scheme) ? (
            <div className="flex flex-wrap items-center gap-1">
              {ATTRIBUTES.map(row => (
                <button
                  key={row.id}
                  type="button"
                  onClick={() => setAttribute(row.id)}
                  className={cn(
                    'focus-ring h-6 rounded-full border px-2 text-[10.5px] font-medium transition-colors',
                    attribute === row.id
                      ? 'border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]'
                      : 'border-[var(--border-color)] text-[var(--text-muted)] hover:text-[var(--text-primary)]',
                  )}
                >
                  {row.label}
                </button>
              ))}
            </div>
          ) : (
            <p className="text-[10.5px] text-[var(--text-muted)]">
              {scheme} references resolve to the whole item — no attribute segment.
            </p>
          )}
          {scheme !== 'keepassxc' && takesAttribute(scheme) && attribute === 'custom' ? (
            <input
              value={custom}
              onChange={event => setCustom(event.target.value)}
              placeholder="custom field name"
              aria-label="Custom attribute name"
              className={cn(inputClass, 'mono h-7 text-[11.5px]')}
              spellCheck={false}
            />
          ) : null}
          <p className="text-[9.5px] leading-snug text-[var(--text-muted)]">
            Metadata only — Pylora resolves the value at launch and never writes it to the vault.
          </p>
        </div>
      </Modal>
    </>
  )
}
