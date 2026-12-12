/**
 * Live secret-record browser for the identity and connection forms.
 *
 * The catalog comes straight from a password-manager CLI over
 * `list_secret_items`, which only ever returns names, vault/group labels and a
 * reference base. Choosing an item plus an attribute inserts the finished
 * reference (`op://vault/item/password`) into the form — no value is fetched,
 * displayed or stored.
 */

import { Check, Loader2, RefreshCw, Search, ShieldCheck } from 'lucide-react'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '@/lib/api'
import type { SecretCatalogItemDto } from '@/lib/types'
import { cn } from '@/lib/utils'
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
  const [open, setOpen] = useState(false)
  const [scheme, setScheme] = useState(() => schemeFromReference(currentRef) ?? 'op')
  const [items, setItems] = useState<SecretCatalogItemDto[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState<SecretCatalogItemDto | null>(null)
  const [attribute, setAttribute] = useState<AttributeId>('password')
  const [custom, setCustom] = useState('')

  const load = useCallback(async (nextScheme: string) => {
    setLoading(true)
    setError(null)
    try {
      const catalog = await api.listSecretItems(nextScheme)
      setItems(catalog)
    } catch (cause) {
      setItems([])
      setError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!open) return
    void load(scheme)
  }, [open, scheme, load])

  useEffect(() => {
    if (!open) return
    setSelected(null)
    setQuery('')
    setCustom('')
    setAttribute('password')
  }, [open, scheme])

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle) return items
    return items.filter(item =>
      `${item.vaultOrGroup} ${item.itemName} ${item.secretRef}`.toLowerCase().includes(needle),
    )
  }, [items, query])

  const reference = selected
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
            {SCHEMES.map(row => (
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
            ))}
            <button
              type="button"
              onClick={() => void load(scheme)}
              aria-label="Refresh secret catalog"
              title="Refresh"
              className="ml-auto flex h-7 w-7 shrink-0 items-center justify-center rounded text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
            >
              {loading ? <Loader2 size={12} className="animate-spin" /> : <RefreshCw size={12} />}
            </button>
          </div>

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
              className={cn(inputClass, 'h-8 pl-7 text-[12px]')}
              spellCheck={false}
            />
          </div>

          <div className="max-h-[300px] overflow-y-auto rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] p-1">
            {loading && items.length === 0 ? (
              <div className="flex items-center justify-center gap-2 px-3 py-8 text-[11.5px] text-[var(--text-muted)]">
                <Loader2 size={13} className="animate-spin text-[var(--accent)]" />
                Reading the {scheme} catalog…
              </div>
            ) : filtered.length > 0 ? (
              filtered.map(item => {
                const active = selected?.secretRef === item.secretRef
                return (
                  <button
                    key={`${item.scheme}-${item.secretRef}`}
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

          {takesAttribute(scheme) ? (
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
          {takesAttribute(scheme) && attribute === 'custom' ? (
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
