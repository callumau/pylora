import {
  ChevronDown,
  ChevronRight,
  KeyRound,
  Loader2,
  Network,
  Pencil,
  Plus,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '@/lib/api'
import type {
  ConnectionDto,
  IdentityDto,
  ProtocolId,
  SaveConnectionInput,
  SerialConfigDto,
  SshTunnelDto,
} from '@/lib/types'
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

interface TunnelRowState {
  kind: 'local' | 'remote' | 'dynamic'
  bindAddress: string
  bindPort: string
  targetHost: string
  targetPort: string
  label: string
}

const TUNNEL_KIND_OPTIONS = [
  { value: 'local', label: 'Local (-L)' },
  { value: 'remote', label: 'Remote (-R)' },
  { value: 'dynamic', label: 'SOCKS5 (-D)' },
]

function tunnelRowsFromDto(tunnels?: SshTunnelDto[]): TunnelRowState[] {
  if (!tunnels) return []
  return tunnels.map(tunnel => ({
    kind: tunnel.kind === 'remote' || tunnel.kind === 'dynamic' ? tunnel.kind : 'local',
    bindAddress:
      tunnel.bindAddress && tunnel.bindAddress !== '[locked]' ? tunnel.bindAddress : '127.0.0.1',
    bindPort: String(tunnel.bindPort),
    targetHost:
      tunnel.targetHost && tunnel.targetHost !== '[locked]' ? tunnel.targetHost : '',
    targetPort: tunnel.targetPort ? String(tunnel.targetPort) : '',
    label: tunnel.label ?? '',
  }))
}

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
  serialConfig: SerialConfigDto
  rdpClient: string
  proxyCommand: string
  initScript: string
  sshTunnels: TunnelRowState[]
  sshKeepaliveSecs: string
  ptyAntiIdle: 'inherit' | 'true' | 'false'
  keepaliveMaxIdleMins: string
  sshForwardAgent: boolean
}

const DEFAULT_SERIAL_CONFIG: SerialConfigDto = {
  device: '',
  baudRate: 115200,
  dataBits: 8,
  parity: 'none',
  stopBits: 1,
  flowControl: 'none',
}

const RDP_CLIENT_OPTIONS = [
  { value: '', label: 'Auto' },
  { value: 'freerdp', label: 'FreeRDP' },
  { value: 'mstsc', label: 'Windows Remote Desktop (mstsc)' },
  { value: 'remmina', label: 'Remmina' },
]

function defaultPort(protocol: ProtocolId): number {
  return protocol === 'rdp' ? 3389 : protocol === 'vnc' ? 5900 : 22
}

function protocolId(protocol: string): ProtocolId {
  const lower = protocol.toLowerCase()
  if (lower === 'rdp' || lower === 'vnc' || lower === 'serial') return lower
  return 'ssh'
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
  const [tunnelsOpen, setTunnelsOpen] = useState(false)
  const [advancedOpen, setAdvancedOpen] = useState(false)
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
    serialConfig: { ...DEFAULT_SERIAL_CONFIG },
    rdpClient: '',
    proxyCommand: '',
    initScript: '',
    sshTunnels: [],
    sshKeepaliveSecs: '',
    ptyAntiIdle: 'inherit',
    keepaliveMaxIdleMins: '',
    sshForwardAgent: false,
  })

  useEffect(() => {
    if (!editor) return
    setError(null)
    setSubmitting(false)
    const connection = editor.connection
    if (connection) {
      setAuthMode(authModeFor(connection))
      const protocol = protocolId(connection.protocol)
      const host = connection.host === '[locked]' ? '' : connection.host
      setForm({
        name: connection.name,
        protocol,
        host,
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
        serialConfig: connection.serialConfig
          ? { ...connection.serialConfig }
          : { ...DEFAULT_SERIAL_CONFIG, device: host },
        rdpClient: connection.rdpClient ?? '',
        proxyCommand:
          connection.proxyCommand === '[locked]' ? '' : (connection.proxyCommand ?? ''),
        initScript: connection.initScript === '[locked]' ? '' : (connection.initScript ?? ''),
        sshTunnels: tunnelRowsFromDto(connection.sshTunnels),
        sshKeepaliveSecs:
          connection.sshKeepaliveSecs !== null && connection.sshKeepaliveSecs !== undefined
            ? String(connection.sshKeepaliveSecs)
            : '',
        ptyAntiIdle: connection.ptyAntiIdle ?? 'inherit',
        keepaliveMaxIdleMins:
          connection.keepaliveMaxIdleMins !== null && connection.keepaliveMaxIdleMins !== undefined
            ? String(connection.keepaliveMaxIdleMins)
            : '',
        sshForwardAgent: Boolean(connection.sshForwardAgent),
      })
      setTunnelsOpen(Boolean(connection.sshTunnels && connection.sshTunnels.length > 0))
      setAdvancedOpen(
        Boolean(
          connection.proxyCommand ||
            connection.initScript ||
            connection.sshKeepaliveSecs !== null && connection.sshKeepaliveSecs !== undefined ||
            (connection.ptyAntiIdle && connection.ptyAntiIdle !== 'inherit') ||
            connection.keepaliveMaxIdleMins !== null && connection.keepaliveMaxIdleMins !== undefined ||
            connection.sshForwardAgent,
        ),
      )
    } else {
      setAuthMode('ssh-key')
      setTunnelsOpen(false)
      setAdvancedOpen(false)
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
        serialConfig: { ...DEFAULT_SERIAL_CONFIG },
        rdpClient: '',
        proxyCommand: '',
        initScript: '',
        sshTunnels: [],
        sshKeepaliveSecs: '',
        ptyAntiIdle: 'inherit',
        keepaliveMaxIdleMins: '',
        sshForwardAgent: false,
      })
    }
  }, [editor, snapshot.settings.defaultLogging, snapshot.currentOsUser])

  const update = <K extends keyof FormState>(key: K, value: FormState[K]) => {
    setError(null)
    setForm(current => ({ ...current, [key]: value }))
  }

  const updateSerial = <K extends keyof SerialConfigDto>(
    key: K,
    value: SerialConfigDto[K],
  ) => {
    setError(null)
    setForm(current => ({
      ...current,
      serialConfig: { ...current.serialConfig, [key]: value },
    }))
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

  const addTunnel = () => {
    setError(null)
    setTunnelsOpen(true)
    setForm(current => ({
      ...current,
      sshTunnels: [
        ...current.sshTunnels,
        {
          kind: 'local',
          bindAddress: '127.0.0.1',
          bindPort: '8080',
          targetHost: '127.0.0.1',
          targetPort: '8080',
          label: '',
        },
      ],
    }))
  }

  const updateTunnel = <K extends keyof TunnelRowState>(
    index: number,
    key: K,
    value: TunnelRowState[K],
  ) => {
    setError(null)
    setForm(current => ({
      ...current,
      sshTunnels: current.sshTunnels.map((row, idx) =>
        idx === index ? { ...row, [key]: value } : row,
      ),
    }))
  }

  const removeTunnel = (index: number) => {
    setError(null)
    setForm(current => ({
      ...current,
      sshTunnels: current.sshTunnels.filter((_, idx) => idx !== index),
    }))
  }

  const identityOptions = [
    { value: '', label: 'No identity' },
    ...snapshot.identities.vaultIdentities.map(identity => ({
      value: identity.id,
      label: `Vault · ${identity.name}`,
    })),
  ]

  const selectedIdentity: IdentityDto | undefined = form.identityId
    ? snapshot.identities.vaultIdentities.find(identity => identity.id === form.identityId)
    : undefined

  const submit = async () => {
    setError(null)
    const serial = form.protocol === 'serial'
    const name = form.name.trim()
    const host = serial ? form.serialConfig.device.trim() : form.host.trim()
    if (!name) {
      setError('Connection name cannot be empty')
      return
    }
    if (!host) {
      setError(serial ? 'Serial device cannot be empty' : 'Host cannot be empty')
      return
    }
    if (!serial && authMode === 'identity' && !form.identityId) {
      setError('Select an identity or choose another authentication mode')
      return
    }
    if (serial && (!Number.isFinite(form.serialConfig.baudRate) || form.serialConfig.baudRate <= 0)) {
      setError('Baud rate must be a positive number')
      return
    }
    const rawPort = form.port.trim()
    const port = serial ? 0 : rawPort ? Number.parseInt(rawPort, 10) : defaultPort(form.protocol)
    if (!serial && (!Number.isFinite(port) || port < 1 || port > 65535)) {
      setError('Port must be between 1 and 65535')
      return
    }
    // An identity owns username, secret ref and key file, so the connection
    // only carries the link — a stale local username would silently override
    // the identity's own username at launch time.
    const credentials = serial
      ? {
          username: null,
          authMethod: null,
          identityId: null,
          secretRef: null,
          identityFile: null,
        }
      : authMode === 'identity'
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
    const sshTunnels: SshTunnelDto[] = []
    if (form.protocol === 'ssh') {
      for (let i = 0; i < form.sshTunnels.length; i += 1) {
        const row = form.sshTunnels[i]
        const bindPort = Number.parseInt(row.bindPort, 10)
        if (!Number.isFinite(bindPort) || bindPort < 1 || bindPort > 65535) {
          setError(`Port forward #${i + 1}: bind port must be between 1 and 65535.`)
          return
        }
        const bindAddress = row.bindAddress.trim() || '127.0.0.1'
        if (row.kind === 'dynamic') {
          sshTunnels.push({
            kind: 'dynamic',
            bindAddress,
            bindPort,
            targetHost: null,
            targetPort: null,
            label: row.label.trim() || null,
          })
        } else {
          const targetHost = row.targetHost.trim()
          const targetPort = Number.parseInt(row.targetPort, 10)
          if (!targetHost) {
            setError(`Port forward #${i + 1}: target host is required.`)
            return
          }
          if (!Number.isFinite(targetPort) || targetPort < 1 || targetPort > 65535) {
            setError(`Port forward #${i + 1}: target port must be between 1 and 65535.`)
            return
          }
          sshTunnels.push({
            kind: row.kind,
            bindAddress,
            bindPort,
            targetHost,
            targetPort,
            label: row.label.trim() || null,
          })
        }
      }
    }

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
      serialConfig: serial ? { ...form.serialConfig, device: host } : null,
      rdpClient: form.protocol === 'rdp' ? form.rdpClient.trim() || null : null,
      proxyCommand: form.proxyCommand.trim() || null,
      initScript: form.initScript.trim() || null,
      sshTunnels: form.protocol === 'ssh' ? sshTunnels : null,
      sshKeepaliveSecs:
        form.protocol === 'ssh' && form.sshKeepaliveSecs !== ''
          ? Number.parseInt(form.sshKeepaliveSecs, 10)
          : null,
      ptyAntiIdle:
        form.protocol === 'ssh' && form.ptyAntiIdle !== 'inherit' ? form.ptyAntiIdle : null,
      keepaliveMaxIdleMins:
        form.protocol === 'ssh' && form.keepaliveMaxIdleMins !== ''
          ? Number.parseInt(form.keepaliveMaxIdleMins, 10)
          : null,
      sshForwardAgent: form.protocol === 'ssh' ? form.sshForwardAgent : false,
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
      hint={`Templates like {{ user }} are filled in from your local settings at launch. Defaults to ${fallbackUser}.`}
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
      hint="Reference only — Pylora resolves it at launch and never stores the secret here. Shared vaults require a one-time local approval per host."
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
          ? 'Changes are written as one readable file and committed to this vault.'
          : 'Add an SSH, RDP, VNC or Serial target. Secrets stay as references — never plaintext.'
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
              setForm(current => {
                const host =
                  protocol === 'serial' && current.protocol !== 'serial'
                    ? current.host
                    : current.protocol === 'serial' && protocol !== 'serial'
                      ? current.serialConfig.device
                      : current.host
                return {
                  ...current,
                  protocol,
                  host: protocol === 'serial' ? current.host : host,
                  serialConfig:
                    protocol === 'serial'
                      ? {
                          ...current.serialConfig,
                          device: current.serialConfig.device || current.host,
                        }
                      : current.serialConfig,
                  port:
                    current.port === '' || current.port === String(defaultPort(current.protocol))
                      ? String(defaultPort(protocol))
                      : current.port,
                }
              })
            }}
            options={[
              { value: 'ssh', label: 'SSH' },
              { value: 'rdp', label: 'RDP' },
              { value: 'vnc', label: 'VNC' },
              { value: 'serial', label: 'Serial' },
            ]}
          />
        </Field>

        {form.protocol === 'serial' ? (
          <>
            <Field
              label="Serial device"
              htmlFor="connection-serial-device"
              hint="Local device path on this machine."
              className="sm:col-span-2"
            >
              <input
                id="connection-serial-device"
                value={form.serialConfig.device}
                onChange={event => updateSerial('device', event.target.value)}
                placeholder="/dev/ttyUSB0"
                className={cn(inputClass, 'mono')}
                spellCheck={false}
              />
            </Field>
            <Field label="Baud rate" htmlFor="connection-serial-baud">
              <input
                id="connection-serial-baud"
                type="number"
                min={50}
                max={4000000}
                value={form.serialConfig.baudRate}
                onChange={event => {
                  const value = Number.parseInt(event.target.value, 10)
                  if (Number.isFinite(value)) updateSerial('baudRate', value)
                }}
                className={inputClass}
              />
            </Field>
            <Field label="Data bits" htmlFor="connection-serial-data">
              <Select
                id="connection-serial-data"
                value={String(form.serialConfig.dataBits)}
                onValueChange={value => updateSerial('dataBits', Number(value))}
                options={[5, 6, 7, 8].map(bits => ({ value: String(bits), label: String(bits) }))}
              />
            </Field>
            <Field label="Parity" htmlFor="connection-serial-parity">
              <Select
                id="connection-serial-parity"
                value={form.serialConfig.parity}
                onValueChange={value => updateSerial('parity', value as SerialConfigDto['parity'])}
                options={[
                  { value: 'none', label: 'None' },
                  { value: 'odd', label: 'Odd' },
                  { value: 'even', label: 'Even' },
                ]}
              />
            </Field>
            <Field label="Stop bits" htmlFor="connection-serial-stop">
              <Select
                id="connection-serial-stop"
                value={String(form.serialConfig.stopBits)}
                onValueChange={value => updateSerial('stopBits', Number(value))}
                options={[
                  { value: '1', label: '1' },
                  { value: '2', label: '2' },
                ]}
              />
            </Field>
            <Field label="Flow control" htmlFor="connection-serial-flow">
              <Select
                id="connection-serial-flow"
                value={form.serialConfig.flowControl}
                onValueChange={value =>
                  updateSerial('flowControl', value as SerialConfigDto['flowControl'])
                }
                options={[
                  { value: 'none', label: 'None' },
                  { value: 'hardware', label: 'Hardware' },
                  { value: 'software', label: 'Software' },
                ]}
              />
            </Field>
          </>
        ) : (
          <>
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
          </>
        )}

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

        {form.protocol === 'rdp' ? (
          <Field
            label="RDP client"
            htmlFor="connection-rdp-client"
            hint="Auto picks the default RDP client on this platform."
          >
            <Select
              id="connection-rdp-client"
              value={form.rdpClient}
              onValueChange={value => update('rdpClient', value)}
              options={RDP_CLIENT_OPTIONS}
            />
          </Field>
        ) : null}

        {form.protocol === 'serial' ? (
          <div className="rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5 text-[11.5px] leading-relaxed text-[var(--text-muted)] sm:col-span-2">
            Serial connections use the device's own line settings — no username or password is stored.
          </div>
        ) : (
          <>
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
              Keys come from your <span className="mono">SSH Agent</span> — no secret reference or key file is stored on the connection.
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

          </>
        )}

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
              Capture the raw terminal output and a readable transcript outside the vault.
            </p>
          </div>
          <Switch
            checked={form.loggingEnabled}
            onCheckedChange={value => update('loggingEnabled', value)}
            label="Session logging"
          />
        </div>

        {form.protocol === 'ssh' ? (
          <div className="rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] sm:col-span-2">
            <button
              type="button"
              aria-expanded={tunnelsOpen}
              onClick={() => setTunnelsOpen(open => !open)}
              className="flex w-full items-start justify-between gap-2 px-3 py-2.5 text-left"
            >
              <span className="min-w-0">
                <span className="flex items-center gap-1.5 text-[12.5px] font-medium">
                  {tunnelsOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                  <Network size={12} className="text-[var(--text-muted)]" />
                  Port forwards (SSH tunnels)
                  {form.sshTunnels.length > 0 ? (
                    <span className="mono rounded bg-[var(--bg-surface)] px-1.5 py-0.5 text-[10.5px] text-[var(--text-secondary)]">
                      {form.sshTunnels.length}
                    </span>
                  ) : null}
                </span>
                <span className="mt-0.5 block text-[11px] leading-snug text-[var(--text-muted)]">
                  Forward local (-L), remote (-R), or SOCKS5 (-D) ports through this SSH session.
                  Bind address is restricted to loopback (127.0.0.1, ::1, or localhost).
                </span>
              </span>
            </button>
            {tunnelsOpen ? (
              <div className="space-y-2.5 border-t border-[var(--border-color)] p-3">
                {form.sshTunnels.length === 0 ? (
                  <p className="text-[11.5px] text-[var(--text-muted)]">
                    No port forwards configured yet.
                  </p>
                ) : (
                  form.sshTunnels.map((row, index) => (
                    <div
                      key={index}
                      className="space-y-2 rounded-md border border-[var(--border-color)] bg-[var(--bg-surface)] p-2.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="w-40">
                          <Select
                            value={row.kind}
                            onValueChange={value =>
                              updateTunnel(
                                index,
                                'kind',
                                value as 'local' | 'remote' | 'dynamic',
                              )
                            }
                            options={TUNNEL_KIND_OPTIONS}
                            ariaLabel={`Tunnel ${index + 1} type`}
                          />
                        </div>
                        <input
                          value={row.label}
                          onChange={event => updateTunnel(index, 'label', event.target.value)}
                          placeholder="Optional label (e.g. Postgres)"
                          aria-label={`Tunnel ${index + 1} label`}
                          className={cn(inputClass, 'h-8 flex-1 text-[12px]')}
                        />
                        <button
                          type="button"
                          onClick={() => removeTunnel(index)}
                          aria-label={`Remove port forward ${index + 1}`}
                          className="focus-ring rounded p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--red)]"
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                        <input
                          value={row.bindAddress}
                          onChange={event =>
                            updateTunnel(index, 'bindAddress', event.target.value)
                          }
                          placeholder="127.0.0.1"
                          aria-label={`Tunnel ${index + 1} bind address`}
                          className={cn(inputClass, 'mono h-8 text-[12px]')}
                          spellCheck={false}
                        />
                        <input
                          value={row.bindPort}
                          onChange={event => updateTunnel(index, 'bindPort', event.target.value)}
                          placeholder="Bind port"
                          aria-label={`Tunnel ${index + 1} bind port`}
                          inputMode="numeric"
                          className={cn(inputClass, 'mono h-8 text-[12px]')}
                        />
                        {row.kind !== 'dynamic' ? (
                          <>
                            <input
                              value={row.targetHost}
                              onChange={event =>
                                updateTunnel(index, 'targetHost', event.target.value)
                              }
                              placeholder="Target host"
                              aria-label={`Tunnel ${index + 1} target host`}
                              className={cn(inputClass, 'mono h-8 text-[12px]')}
                              spellCheck={false}
                            />
                            <input
                              value={row.targetPort}
                              onChange={event =>
                                updateTunnel(index, 'targetPort', event.target.value)
                              }
                              placeholder="Target port"
                              aria-label={`Tunnel ${index + 1} target port`}
                              inputMode="numeric"
                              className={cn(inputClass, 'mono h-8 text-[12px]')}
                            />
                          </>
                        ) : (
                          <p className="col-span-2 self-center text-[11px] text-[var(--text-muted)]">
                            Dynamic SOCKS5 proxy on bind address:port.
                          </p>
                        )}
                      </div>
                    </div>
                  ))
                )}
                <Button variant="secondary" size="xs" onClick={addTunnel}>
                  <Plus size={12} />
                  Add port forward
                </Button>
              </div>
            ) : null}
          </div>
        ) : null}

        <div className="rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] sm:col-span-2">
          <button
            type="button"
            aria-expanded={advancedOpen}
            onClick={() => setAdvancedOpen(open => !open)}
            className="flex w-full items-start justify-between gap-2 px-3 py-2.5 text-left"
          >
            <span className="min-w-0">
              <span className="flex items-center gap-1.5 text-[12.5px] font-medium">
                {advancedOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                Advanced
              </span>
              <span className="mt-0.5 block text-[11px] leading-snug text-[var(--text-muted)]">
                Keep-alive overrides, switch anti-idle, SSH agent forwarding, proxy command and startup script.
              </span>
            </span>
          </button>
          {advancedOpen ? (
            <div className="grid grid-cols-1 gap-3 border-t border-[var(--border-color)] p-3 sm:grid-cols-2">
              {form.protocol === 'ssh' ? (
                <>
                  <Field
                    label="SSH keep-alive interval"
                    htmlFor="connection-ssh-keepalive"
                    hint="Override global ServerAliveInterval for this host."
                  >
                    <Select
                      id="connection-ssh-keepalive"
                      value={form.sshKeepaliveSecs}
                      onValueChange={value => update('sshKeepaliveSecs', value)}
                      options={[
                        { value: '', label: 'Inherit global setting' },
                        { value: '0', label: 'Off' },
                        { value: '15', label: 'Every 15 s' },
                        { value: '30', label: 'Every 30 s' },
                        { value: '60', label: 'Every 60 s' },
                        { value: '120', label: 'Every 120 s' },
                      ]}
                    />
                  </Field>
                  <Field
                    label="Switch anti-idle (PTY NUL)"
                    htmlFor="connection-pty-anti-idle"
                    hint="Keeps Cisco/Huawei VTY sessions open while active."
                  >
                    <Select
                      id="connection-pty-anti-idle"
                      value={form.ptyAntiIdle}
                      onValueChange={value =>
                        update('ptyAntiIdle', value as 'inherit' | 'true' | 'false')
                      }
                      options={[
                        { value: 'inherit', label: 'Inherit global setting' },
                        { value: 'true', label: 'Enabled (send NUL on idle)' },
                        { value: 'false', label: 'Disabled' },
                      ]}
                    />
                  </Field>
                  <Field
                    label="Pause keep-alive after idle"
                    htmlFor="connection-keepalive-max-idle"
                    hint="Pauses switch anti-idle NUL bytes after no keyboard activity so unattended switches still time out securely."
                  >
                    <Select
                      id="connection-keepalive-max-idle"
                      value={form.keepaliveMaxIdleMins}
                      onValueChange={value => update('keepaliveMaxIdleMins', value)}
                      options={[
                        { value: '', label: 'Inherit global setting' },
                        { value: '15', label: '15 min' },
                        { value: '30', label: '30 min' },
                        { value: '60', label: '60 min' },
                        { value: '120', label: '2 hours' },
                        { value: '240', label: '4 hours' },
                        { value: '0', label: 'Never pause' },
                      ]}
                    />
                  </Field>
                  <div className="flex items-center justify-between gap-3 rounded-md border border-[var(--border-color)] bg-[var(--bg-surface)] px-3 py-2">
                    <div className="min-w-0">
                      <p className="text-[12px] font-medium">SSH agent forwarding</p>
                      <p className="mt-0.5 text-[10.5px] leading-snug text-[var(--text-muted)]">
                        Opt-in (<span className="mono">ForwardAgent=yes</span>). Enable only on trusted hosts.
                      </p>
                    </div>
                    <Switch
                      checked={form.sshForwardAgent}
                      onCheckedChange={value => update('sshForwardAgent', value)}
                      label="SSH agent forwarding"
                    />
                  </div>
                </>
              ) : null}
              <Field
                label="Proxy command"
                htmlFor="connection-proxy-command"
                hint="Shared vaults ask for your approval before running a custom command on this machine."
              >
                <input
                  id="connection-proxy-command"
                  value={form.proxyCommand}
                  onChange={event => update('proxyCommand', event.target.value)}
                  placeholder="ssh -W %h:%p jump.example.com"
                  className={cn(inputClass, 'mono text-[12px]')}
                  spellCheck={false}
                />
              </Field>
              <Field
                label="Init script"
                htmlFor="connection-init-script"
                hint="Optional script run after connecting. Shared vaults require local approval first."
              >
                <textarea
                  id="connection-init-script"
                  value={form.initScript}
                  onChange={event => update('initScript', event.target.value)}
                  placeholder="Optional startup commands…"
                  rows={3}
                  className={cn(inputClass, 'mono h-auto py-2 text-[12px]')}
                  spellCheck={false}
                />
              </Field>
            </div>
          ) : null}
        </div>
      </div>
    </Modal>
  )
}
