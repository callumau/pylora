import { Loader2, Play, RefreshCw, Save, Usb } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { api } from '@/lib/api'
import type { SerialConfigDto, SerialPortDto } from '@/lib/types'
import { cn } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { useI18n } from '@/i18n'
import {
  Badge,
  Button,
  Field,
  FormError,
  inputClass,
  PaneHeader,
  Select,
  Switch,
} from '@/components/ui'

const BAUD_RATES = [9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600]

type Parity = SerialConfigDto['parity']
type FlowControl = SerialConfigDto['flowControl']

function parityFromDetected(value: string | null): Parity {
  const lower = (value ?? '').toLowerCase()
  if (lower === 'odd' || lower === 'even') return lower
  return 'none'
}

function baudOptions(current: number) {
  const rates = BAUD_RATES.includes(current) ? BAUD_RATES : [...BAUD_RATES, current]
  return [
    ...rates.map(rate => ({ value: String(rate), label: String(rate) })),
    { value: 'custom', label: 'Custom…' },
  ]
}

function formatParams(
  baud: number,
  dataBits: number,
  parity: Parity,
  stopBits: number,
): string {
  const parityCode = parity === 'odd' ? 'O' : parity === 'even' ? 'E' : 'N'
  return `${baud} ${dataBits}${parityCode}${stopBits}`
}

function detectedConfig(port: SerialPortDto): SerialConfigDto {
  return {
    device: port.device,
    baudRate: port.detectedBaudRate ?? 115200,
    dataBits:
      port.detectedDataBits !== null && port.detectedDataBits >= 5 && port.detectedDataBits <= 8
        ? port.detectedDataBits
        : 8,
    parity: parityFromDetected(port.detectedParity),
    stopBits: port.detectedStopBits === 2 ? 2 : 1,
    flowControl: 'none',
  }
}

function hasDetected(port: SerialPortDto): boolean {
  return (
    port.detectedBaudRate !== null ||
    port.detectedDataBits !== null ||
    port.detectedParity !== null ||
    port.detectedStopBits !== null
  )
}

function baudChoiceFor(rate: number): string {
  return BAUD_RATES.includes(rate) ? String(rate) : 'custom'
}

export default function SerialPortsView() {
  const { snapshot, run, notify, showConnectionCatalog } = useWorkspace()
  const { t } = useI18n()
  const [includeInactive, setIncludeInactive] = useState(false)
  const [ports, setPorts] = useState<SerialPortDto[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [refreshKey, setRefreshKey] = useState(0)
  const [expandedDevice, setExpandedDevice] = useState<string | null>(null)
  const [config, setConfig] = useState<SerialConfigDto>({
    device: '',
    baudRate: 115200,
    dataBits: 8,
    parity: 'none',
    stopBits: 1,
    flowControl: 'none',
  })
  const [baudChoice, setBaudChoice] = useState('115200')
  const [recordSession, setRecordSession] = useState(true)
  const [vaultName, setVaultName] = useState('')
  const [folderId, setFolderId] = useState('')
  const [formError, setFormError] = useState<string | null>(null)
  const [launching, setLaunching] = useState(false)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    let cancelled = false
    let inFlight = false

    const fetchPorts = (silent: boolean) => {
      if (inFlight) return
      inFlight = true
      if (!silent) {
        setLoading(true)
        setLoadError(null)
      }
      api
        .listSerialPorts({ includeInactive })
        .then(list => {
          if (cancelled) return
          setLoadError(null)
          setPorts(current =>
            JSON.stringify(current) === JSON.stringify(list) ? current : list,
          )
          setLoading(false)
          setExpandedDevice(current =>
            current && list.some(port => port.device === current) ? current : null,
          )
        })
        .catch((cause: unknown) => {
          if (cancelled) return
          if (!silent) {
            setLoadError(cause instanceof Error ? cause.message : String(cause))
            setPorts([])
            setLoading(false)
          }
        })
        .finally(() => {
          inFlight = false
        })
    }

    fetchPorts(false)

    const timer = window.setInterval(() => {
      if (!document.hidden) fetchPorts(true)
    }, 2000)

    const onWake = () => {
      if (!document.hidden) fetchPorts(true)
    }
    window.addEventListener('focus', onWake)
    document.addEventListener('visibilitychange', onWake)

    return () => {
      cancelled = true
      window.clearInterval(timer)
      window.removeEventListener('focus', onWake)
      document.removeEventListener('visibilitychange', onWake)
    }
  }, [includeInactive, refreshKey])

  const refresh = useCallback(() => {
    setRefreshKey(key => key + 1)
  }, [])

  const toggleConfigure = (port: SerialPortDto) => {
    if (expandedDevice === port.device) {
      setExpandedDevice(null)
      return
    }
    const next = detectedConfig(port)
    setConfig(next)
    setBaudChoice(baudChoiceFor(next.baudRate))
    setRecordSession(true)
    setVaultName(`serial-${port.device.split('/').pop() || 'port'}`)
    setFolderId(snapshot.selection.folderFilter ?? '')
    setFormError(null)
    setExpandedDevice(port.device)
  }

  const updateConfig = <K extends keyof SerialConfigDto>(key: K, value: SerialConfigDto[K]) => {
    setFormError(null)
    setConfig(current => ({ ...current, [key]: value }))
  }

  const launch = async () => {
    if (!Number.isFinite(config.baudRate) || config.baudRate <= 0) {
      setFormError(t('serial.invalidBaud'))
      return
    }
    setFormError(null)
    setLaunching(true)
    try {
      await run(
        api.launchSerialPort({
          device: config.device,
          baudRate: config.baudRate,
          dataBits: config.dataBits,
          parity: config.parity,
          stopBits: config.stopBits,
          flowControl: config.flowControl,
          recordSession,
        }),
      )
    } finally {
      setLaunching(false)
    }
  }

  const saveToVault = async () => {
    const name = vaultName.trim()
    if (!name) {
      setFormError(t('serial.nameRequired'))
      return
    }
    if (!Number.isFinite(config.baudRate) || config.baudRate <= 0) {
      setFormError(t('serial.invalidBaud'))
      return
    }
    setFormError(null)
    setSaving(true)
    try {
      const next = await run(
        api.saveSerialPortToVault({
          name,
          folderId: folderId || null,
          device: config.device,
          baudRate: config.baudRate,
          dataBits: config.dataBits,
          parity: config.parity,
          stopBits: config.stopBits,
          flowControl: config.flowControl,
        }),
      )
      if (next) notify(t('serial.saved', { name }), 'success')
    } finally {
      setSaving(false)
    }
  }

  const folderOptions = [
    { value: '', label: t('serial.rootFolder') },
    ...snapshot.folders.map(folder => ({
      value: folder.id,
      label: `${'  '.repeat(folder.depth)}${folder.name}`,
    })),
  ]

  return (
    <section className="flex min-w-0 flex-1 flex-col bg-[var(--bg-canvas)]">
      <PaneHeader
        title={t('serial.title')}
        icon={<Usb size={15} className="shrink-0 text-[var(--accent)]" />}
        badge={
          <span className="mono shrink-0 rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-1.5 py-px text-[10.5px] text-[var(--text-muted)]">
            {ports.length}
          </span>
        }
        onClose={showConnectionCatalog}
        actions={
          <>
            <div className="flex items-center gap-2 text-[11.5px] font-medium text-[var(--text-secondary)]">
              <Switch
                checked={includeInactive}
                onCheckedChange={setIncludeInactive}
                label={t('serial.showAll')}
              />
              <span>{t('serial.showAll')}</span>
            </div>
            <Button variant="secondary" size="xs" onClick={refresh} disabled={loading}>
              <RefreshCw size={12} className={loading ? 'animate-spin' : undefined} />
              {t('serial.refresh')}
            </Button>
          </>
        }
      />

      <div className="min-h-0 flex-1 overflow-y-auto p-4">
        <div className="mx-auto max-w-[920px] space-y-3">
          <div className="flex items-start justify-between gap-3">
            <p className="text-[12px] leading-relaxed text-[var(--text-muted)]">
              {t('serial.subtitle')}
            </p>
          </div>

          {loadError ? (
            <FormError
              message={t('serial.loadError', { message: loadError })}
            />
          ) : null}

          {loading && ports.length === 0 ? (
            <div className="flex items-center justify-center gap-2 rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] px-4 py-10 text-[12px] text-[var(--text-muted)]">
              <Loader2 size={14} className="animate-spin text-[var(--accent)]" />
              {t('common.loading')}
            </div>
          ) : ports.length === 0 && !loadError ? (
            <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-[var(--border-color)] bg-[var(--bg-panel)] px-6 py-12 text-center">
              <Usb size={22} className="text-[var(--text-muted)]" />
              <p className="text-[13px] font-semibold">
                {includeInactive ? t('serial.noPorts') : t('serial.noActivePorts')}
              </p>
              <p className="max-w-sm text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                {includeInactive
                  ? t('serial.noPortsHint')
                  : t('serial.noActivePortsHint')}
              </p>
              <div className="mt-1 flex flex-wrap items-center justify-center gap-2">
                {!includeInactive ? (
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={() => setIncludeInactive(true)}
                  >
                    {t('serial.showAll')}
                  </Button>
                ) : null}
                <Button variant="secondary" size="xs" onClick={refresh} disabled={loading}>
                  <RefreshCw size={12} className={loading ? 'animate-spin' : undefined} />
                  {t('serial.refresh')}
                </Button>
              </div>
            </div>
          ) : (
            ports.map(port => {
              const details = detectedConfig(port)
              const params = formatParams(
                details.baudRate,
                details.dataBits,
                details.parity,
                details.stopBits,
              )
              const expanded = expandedDevice === port.device
              return (
                <article
                  key={port.device}
                  className={cn(
                    'overflow-hidden rounded-lg border bg-[var(--bg-panel)] transition-colors',
                    expanded
                      ? 'border-[var(--accent-border)]'
                      : 'border-[var(--border-color)]',
                  )}
                >
                  <div className="flex flex-wrap items-center gap-3 px-4 py-3">
                    <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--accent)]">
                      <Usb size={16} />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <span className="truncate text-[13px] font-semibold">
                          {port.label || port.product || port.device}
                        </span>
                        <Badge tone={port.isActive ? 'green' : 'neutral'}>
                          {port.isActive ? t('serial.active') : t('serial.inactive')}
                        </Badge>
                        {port.isUsb ? <Badge tone="accent">{t('serial.usb')}</Badge> : null}
                      </div>
                      <p className="mono mt-0.5 truncate text-[11.5px] text-[var(--text-muted)]">
                        {port.device}
                        {port.manufacturer || port.product
                          ? ` · ${[port.manufacturer, port.product].filter(Boolean).join(' ')}`
                          : ''}
                      </p>
                      <p className="mt-0.5 text-[11px] text-[var(--text-secondary)]">
                        {hasDetected(port)
                          ? t('serial.detected', { params })
                          : t('serial.defaults', { params })}
                      </p>
                    </div>
                    <Button
                      variant={expanded ? 'subtle' : 'secondary'}
                      size="xs"
                      onClick={() => toggleConfigure(port)}
                    >
                      {expanded ? t('serial.hideConfig') : t('serial.configureLaunch')}
                    </Button>
                  </div>

                  {expanded ? (
                    <div className="border-t border-[var(--border-color)] bg-[var(--bg-canvas)] px-4 py-3">
                      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
                        <Field label={t('serial.baudRate')} htmlFor={`serial-baud-${port.device}`}>
                          <Select
                            id={`serial-baud-${port.device}`}
                            value={baudChoice}
                            onValueChange={value => {
                              setFormError(null)
                              setBaudChoice(value)
                              if (value !== 'custom') updateConfig('baudRate', Number(value))
                            }}
                            options={baudOptions(config.baudRate)}
                          />
                        </Field>
                        <Field label={t('serial.dataBits')} htmlFor={`serial-data-${port.device}`}>
                          <Select
                            id={`serial-data-${port.device}`}
                            value={String(config.dataBits)}
                            onValueChange={value => updateConfig('dataBits', Number(value))}
                            options={[5, 6, 7, 8].map(bits => ({
                              value: String(bits),
                              label: String(bits),
                            }))}
                          />
                        </Field>
                        <Field label={t('serial.parity')} htmlFor={`serial-parity-${port.device}`}>
                          <Select
                            id={`serial-parity-${port.device}`}
                            value={config.parity}
                            onValueChange={value => updateConfig('parity', value as Parity)}
                            options={[
                              { value: 'none', label: t('serial.parityNone') },
                              { value: 'odd', label: t('serial.parityOdd') },
                              { value: 'even', label: t('serial.parityEven') },
                            ]}
                          />
                        </Field>
                        <Field label={t('serial.stopBits')} htmlFor={`serial-stop-${port.device}`}>
                          <Select
                            id={`serial-stop-${port.device}`}
                            value={String(config.stopBits)}
                            onValueChange={value => updateConfig('stopBits', Number(value))}
                            options={[
                              { value: '1', label: '1' },
                              { value: '2', label: '2' },
                            ]}
                          />
                        </Field>
                        <Field
                          label={t('serial.flowControl')}
                          htmlFor={`serial-flow-${port.device}`}
                        >
                          <Select
                            id={`serial-flow-${port.device}`}
                            value={config.flowControl}
                            onValueChange={value =>
                              updateConfig('flowControl', value as FlowControl)
                            }
                            options={[
                              { value: 'none', label: t('serial.flowNone') },
                              { value: 'hardware', label: t('serial.flowHardware') },
                              { value: 'software', label: t('serial.flowSoftware') },
                            ]}
                          />
                        </Field>
                      </div>

                      {baudChoice === 'custom' ? (
                        <div className="mt-3 max-w-[220px]">
                          <Field
                            label={t('serial.customBaud')}
                            htmlFor={`serial-custom-baud-${port.device}`}
                          >
                            <input
                              id={`serial-custom-baud-${port.device}`}
                              type="number"
                              min={50}
                              max={4000000}
                              value={config.baudRate}
                              onChange={event => {
                                const value = Number.parseInt(event.target.value, 10)
                                if (Number.isFinite(value)) updateConfig('baudRate', value)
                              }}
                              className={inputClass}
                            />
                          </Field>
                        </div>
                      ) : null}

                      <div className="mt-3 flex flex-wrap items-center justify-between gap-3 rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-3 py-2.5">
                        <div className="flex min-w-0 items-center gap-2.5">
                          <input
                            id={`serial-record-${port.device}`}
                            type="checkbox"
                            checked={recordSession}
                            onChange={event => setRecordSession(event.target.checked)}
                            className="h-4 w-4 shrink-0 accent-[var(--accent)]"
                          />
                          <label
                            htmlFor={`serial-record-${port.device}`}
                            className="cursor-pointer text-[12.5px] font-medium"
                          >
                            {t('serial.recordSession')}
                            <span className="mt-0.5 block text-[10.5px] font-normal text-[var(--text-muted)]">
                              {t('serial.recordSessionHint')}
                            </span>
                          </label>
                        </div>
                        <Button
                          variant="primary"
                          size="sm"
                          disabled={launching || saving}
                          onClick={() => void launch()}
                        >
                          {launching ? (
                            <Loader2 size={13} className="animate-spin" />
                          ) : (
                            <Play size={13} />
                          )}
                          {launching ? t('serial.connecting') : t('serial.connect')}
                        </Button>
                      </div>

                      <div className="mt-3 rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] p-3">
                        <p className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                          {t('serial.saveToVault')}
                        </p>
                        <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Field
                            label={t('serial.vaultName')}
                            htmlFor={`serial-name-${port.device}`}
                          >
                            <input
                              id={`serial-name-${port.device}`}
                              value={vaultName}
                              onChange={event => {
                                setFormError(null)
                                setVaultName(event.target.value)
                              }}
                              className={inputClass}
                              spellCheck={false}
                            />
                          </Field>
                          <Field
                            label={t('serial.vaultFolder')}
                            htmlFor={`serial-folder-${port.device}`}
                          >
                            <Select
                              id={`serial-folder-${port.device}`}
                              value={folderId}
                              onValueChange={setFolderId}
                              options={folderOptions}
                            />
                          </Field>
                        </div>
                        {formError ? (
                          <div className="mt-2">
                            <FormError message={formError} />
                          </div>
                        ) : null}
                        <div className="mt-3 flex justify-end">
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={saving || launching}
                            onClick={() => void saveToVault()}
                          >
                            {saving ? (
                              <Loader2 size={13} className="animate-spin" />
                            ) : (
                              <Save size={13} />
                            )}
                            {saving ? t('serial.saving') : t('serial.saveToVault')}
                          </Button>
                        </div>
                      </div>
                    </div>
                  ) : null}
                </article>
              )
            })
          )}
        </div>
      </div>
    </section>
  )
}
