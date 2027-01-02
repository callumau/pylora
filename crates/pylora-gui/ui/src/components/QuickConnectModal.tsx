import { Lock, Play, Zap } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '@/lib/api'
import { cn } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { Button, Field, FormError, inputClass, Modal, Select, Switch } from '@/components/ui'

type QuickProtocol = 'ssh' | 'rdp' | 'vnc'

const PROTOCOL_OPTIONS: { value: QuickProtocol; label: string }[] = [
  { value: 'ssh', label: 'SSH' },
  { value: 'rdp', label: 'RDP' },
  { value: 'vnc', label: 'VNC' },
]

function defaultPortFor(protocol: QuickProtocol): number {
  if (protocol === 'rdp') return 3389
  if (protocol === 'vnc') return 5900
  return 22
}

/** Parse shorthand like `alice@10.0.0.5:2222` or `ssh://alice@host:2222`. */
function parseEndpointShorthand(raw: string): {
  protocol?: QuickProtocol
  username?: string
  host: string
  port?: string
} {
  let text = raw.trim()
  let protocol: QuickProtocol | undefined
  for (const scheme of ['ssh', 'rdp', 'vnc'] as const) {
    if (text.toLowerCase().startsWith(`${scheme}://`)) {
      protocol = scheme
      text = text.slice(scheme.length + 3)
      break
    }
  }
  let username: string | undefined
  const atIndex = text.lastIndexOf('@')
  if (atIndex > 0) {
    username = text.slice(0, atIndex)
    text = text.slice(atIndex + 1)
  }
  // Handle [ipv6]:port or host:port (avoid splitting bare IPv6).
  let host = text
  let port: string | undefined
  const bracketMatch = /^\[([^\]]+)\](?::(\d+))?$/.exec(text)
  if (bracketMatch) {
    host = bracketMatch[1]
    port = bracketMatch[2]
  } else if ((text.match(/:/g) ?? []).length === 1) {
    const [h, p] = text.split(':')
    if (h && /^\d+$/.test(p)) {
      host = h
      port = p
    }
  }
  return { protocol, username, host, port }
}

export default function QuickConnectModal({
  open,
  onClose,
}: {
  open: boolean
  onClose: () => void
}) {
  const { snapshot, runCaptured, notify, openVaultModal } = useWorkspace()
  const [protocol, setProtocol] = useState<QuickProtocol>('ssh')
  const [host, setHost] = useState('')
  const [port, setPort] = useState('22')
  const [username, setUsername] = useState('')
  const [saveToVault, setSaveToVault] = useState(false)
  const [name, setName] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (!open) return
    setProtocol('ssh')
    setHost('')
    setPort('22')
    setUsername(snapshot.currentOsUser ?? '')
    setSaveToVault(false)
    setName('')
    setError(null)
    setSubmitting(false)
  }, [open, snapshot.currentOsUser])

  const handleHostChange = (value: string) => {
    setError(null)
    if (value.includes('@') || value.includes('://') || /:\d+$/.test(value.trim())) {
      const parsed = parseEndpointShorthand(value)
      if (parsed.protocol) {
        setProtocol(parsed.protocol)
        if (!parsed.port) setPort(String(defaultPortFor(parsed.protocol)))
      }
      if (parsed.username !== undefined) setUsername(parsed.username)
      if (parsed.port !== undefined) setPort(parsed.port)
      setHost(parsed.host)
      return
    }
    setHost(value)
  }

  const handleProtocolChange = (next: string) => {
    const value = (next === 'rdp' || next === 'vnc' ? next : 'ssh') as QuickProtocol
    const prevDefault = String(defaultPortFor(protocol))
    setProtocol(value)
    if (port.trim() === '' || port.trim() === prevDefault) {
      setPort(String(defaultPortFor(value)))
    }
    setError(null)
  }

  const submit = async () => {
    const trimmedHost = host.trim()
    if (!trimmedHost) {
      setError('Enter a hostname or IP address.')
      return
    }
    let parsedPort: number | null = null
    if (port.trim() !== '') {
      const num = Number.parseInt(port.trim(), 10)
      if (!Number.isInteger(num) || num < 1 || num > 65535) {
        setError('Port must be between 1 and 65535.')
        return
      }
      parsedPort = num
    }
    if (saveToVault && snapshot.activeVault.locked) {
      setError('Unlock the active vault to save this connection, or turn off "Save to active vault".')
      return
    }
    setSubmitting(true)
    setError(null)
    const outcome = await runCaptured(
      api.quickConnect({
        protocol,
        host: trimmedHost,
        port: parsedPort,
        username: username.trim() || null,
        saveToVault,
        name: saveToVault ? name.trim() || trimmedHost : null,
      }),
    )
    setSubmitting(false)
    if (outcome.error) {
      setError(outcome.error)
      return
    }
    if (outcome.snapshot?.notice.message) {
      notify(outcome.snapshot.notice.message, outcome.snapshot.notice.tone)
    }
    onClose()
  }

  return (
    <Modal
      open={open}
      onOpenChange={next => {
        if (!next) onClose()
      }}
      title="Quick Connect"
      description="Launch an ad-hoc SSH, RDP or VNC session immediately without adding a vault entry."
      icon={<Zap size={15} />}
      size="md"
      footer={
        <>
          <Button variant="ghost" size="sm" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            variant="primary"
            size="sm"
            disabled={submitting || host.trim() === ''}
            onClick={() => void submit()}
          >
            <Play size={13} />
            {submitting ? 'Launching…' : 'Connect'}
          </Button>
        </>
      }
    >
      <form
        className="space-y-3.5"
        onSubmit={event => {
          event.preventDefault()
          void submit()
        }}
      >
        <div className="flex items-center gap-2 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2 text-[11.5px] text-[var(--text-muted)]">
          <Zap size={13} className="shrink-0 text-[var(--accent)]" />
          <span>
            Tip: paste <span className="mono text-[var(--text-primary)]">user@host:2222</span> or{' '}
            <span className="mono text-[var(--text-primary)]">ssh://</span> /{' '}
            <span className="mono text-[var(--text-primary)]">rdp://</span> /{' '}
            <span className="mono text-[var(--text-primary)]">vnc://</span> into the host box to
            fill fields automatically.
          </span>
        </div>

        <FormError message={error} />

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Field label="Protocol" htmlFor="quick-connect-protocol">
            <Select
              id="quick-connect-protocol"
              value={protocol}
              onValueChange={handleProtocolChange}
              options={PROTOCOL_OPTIONS}
            />
          </Field>
          <div className="sm:col-span-2">
            <Field label="Host or IP" htmlFor="quick-connect-host">
              <input
                id="quick-connect-host"
                autoFocus
                value={host}
                onChange={event => handleHostChange(event.target.value)}
                placeholder="10.0.10.25 or core-sw-01.internal"
                className={cn(inputClass, 'mono')}
                spellCheck={false}
              />
            </Field>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label="Username" htmlFor="quick-connect-user" hint="Optional for SSH / RDP.">
            <input
              id="quick-connect-user"
              value={username}
              onChange={event => {
                setError(null)
                setUsername(event.target.value)
              }}
              placeholder="admin"
              className={cn(inputClass, 'mono')}
              spellCheck={false}
            />
          </Field>
          <Field
            label="Port"
            htmlFor="quick-connect-port"
            hint="Leave blank for protocol default."
          >
            <input
              id="quick-connect-port"
              value={port}
              onChange={event => {
                setError(null)
                setPort(event.target.value)
              }}
              placeholder={String(defaultPortFor(protocol))}
              inputMode="numeric"
              className={cn(inputClass, 'mono')}
            />
          </Field>
        </div>

        <div className="rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
          <div className="flex items-center justify-between gap-3">
            <div className="min-w-0">
              <p className="text-[12.5px] font-medium">Save to active vault</p>
              <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                Add this endpoint to <span className="font-medium">{snapshot.activeVault.name}</span>{' '}
                before launching.
              </p>
            </div>
            <Switch
              checked={saveToVault}
              onCheckedChange={checked => {
                setError(null)
                setSaveToVault(checked)
              }}
              label="Save to active vault"
            />
          </div>
          {saveToVault ? (
            <div className="mt-3 space-y-2.5 border-t border-[var(--border-color)] pt-2.5">
              {snapshot.activeVault.locked ? (
                <div className="flex items-center justify-between gap-2 rounded-md border border-[var(--amber-border)] bg-[var(--amber-tint)] px-2.5 py-2 text-[11.5px] text-[var(--amber)]">
                  <span className="flex items-center gap-1.5">
                    <Lock size={12} className="shrink-0" />
                    Vault is locked — unlock it before saving a connection.
                  </span>
                  <Button
                    variant="secondary"
                    size="xs"
                    type="button"
                    onClick={() => {
                      onClose()
                      openVaultModal('unlock')
                    }}
                  >
                    Unlock vault
                  </Button>
                </div>
              ) : null}
              <Field label="Connection name" htmlFor="quick-connect-name">
                <input
                  id="quick-connect-name"
                  value={name}
                  onChange={event => setName(event.target.value)}
                  placeholder={host.trim() || 'Core Switch 01'}
                  className={inputClass}
                />
              </Field>
            </div>
          ) : null}
        </div>
      </form>
    </Modal>
  )
}
