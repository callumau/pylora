import {
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ClipboardCopy,
  Download,
  ExternalLink,
  FileTerminal,
  Folder,
  Languages,
  Loader2,
  Lock,
  Palette,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  SquareTerminal,
  Terminal,
  Trash2,
  Unlock,
  UserPlus,
} from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { api } from '@/lib/api'
import type {
  AiExecutionPolicyId,
  AiProviderId,
  AiTerminalSettingsBundleDto,
  AiTerminalSettingsDto,
  BuiltinFilterRuleDto,
  ManifestSignatureStatusDto,
  McpSettingsDto,
  SettingsPatchInput,
  ThemePresetDto,
  UpdateChannelId,
  VaultRecipientDto,
} from '@/lib/types'
import { cn, formatIsoTimestamp, formatTimestamp, toneClass, toneDotClass } from '@/lib/utils'
import { SUPPORTED_LOCALES, useI18n } from '@/i18n'
import { useWorkspace, type SettingsSectionId } from '@/lib/workspace'
import {
  Badge,
  Button,
  Field,
  FormError,
  PaneHeader,
  inputClass,
  Select,
  Switch,
} from '@/components/ui'

const SECTIONS: {
  id: SettingsSectionId
  label: string
  description: string
  icon: typeof Palette
}[] = [
  { id: 'appearance', label: 'Appearance', description: 'Themes, fonts and colours', icon: Palette },
  { id: 'terminal', label: 'Terminal', description: 'Where SSH sessions open', icon: SquareTerminal },
  { id: 'logging', label: 'Logging', description: 'Recorded session logs', icon: FileTerminal },
  { id: 'security', label: 'Vault Security', description: 'Encryption, team access and signatures', icon: ShieldCheck },
  { id: 'updates', label: 'Updates', description: 'Signed release checks and channels', icon: Download },
  { id: 'providers', label: 'Secrets & Providers', description: 'Resolved at launch', icon: ShieldCheck },
  { id: 'ai-terminal', label: 'AI Terminal', description: 'pi.dev & AI CLI co-pilot', icon: Sparkles },
  { id: 'mcp', label: 'MCP Connector', description: 'Local-only AI agent bridge', icon: SquareTerminal },
]

const SECTION_COPY: Record<SettingsSectionId, { title: string; description: string }> = {
  appearance: {
    title: 'Appearance',
    description: 'Twelve bundled palettes plus font and custom colour overrides, applied live.',
  },
  terminal: {
    title: 'Terminal & Launch',
    description: 'Choose the external terminal that receives SSH sessions.',
  },
  logging: {
    title: 'Session Logging',
    description: 'Raw session capture, readable transcripts and replay files.',
  },
  security: {
    title: 'Vault Security',
    description: 'Encryption, team access and manifest signature for the active vault.',
  },
  updates: {
    title: 'Updates',
    description: 'Signed release checks, update channels and cumulative changelog.',
  },
  providers: {
    title: 'Secrets & Providers',
    description: 'Vault entries hold references only; values are resolved at launch time.',
  },
  'ai-terminal': {
    title: 'AI-Assisted Terminal',
    description: 'Configure pi.dev or another local AI CLI, default approval policy, and per-host overrides (stored strictly locally outside Git).',
  },
  mcp: {
    title: 'MCP Connector (Local Only)',
    description: 'Local stdio MCP server for AI agents — off by default, with granular scopes and a read-only SSH guard.',
  },
}

const AUTO_LOCK_OPTIONS: { mins: number; label: string }[] = [
  { mins: 0, label: 'Off' },
  { mins: 5, label: '5 min' },
  { mins: 15, label: '15 min' },
  { mins: 30, label: '30 min' },
  { mins: 60, label: '60 min' },
]

function Card({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn('rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-4', className)}>
      {children}
    </div>
  )
}

function SettingRow({
  title,
  description,
  children,
}: {
  title: string
  description: string
  children: ReactNode
}) {
  return (
    <div className="flex items-center justify-between gap-4 border-b border-[var(--border-color)]/60 px-1 py-3 last:border-b-0">
      <div className="min-w-0">
        <p className="text-[12.5px] font-medium">{title}</p>
        <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">{description}</p>
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  )
}

function ThemeCard({
  preset,
  active,
  onSelect,
}: {
  preset: ThemePresetDto
  active: boolean
  onSelect: () => void
}) {
  const palette = preset.palette
  const swatches = [
    palette.panel,
    palette.surface,
    palette.border,
    palette.accent,
    palette.green,
    palette.amber,
    palette.red,
  ]
  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        'focus-ring group rounded-lg border p-2.5 text-left transition-colors',
        active
          ? 'border-[var(--accent)] ring-2 ring-[var(--accent-ring)]'
          : 'border-[var(--border-color)] hover:border-[var(--accent-border)]',
      )}
      style={{ backgroundColor: palette.canvas }}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-[11.5px] font-semibold" style={{ color: palette.text }}>
          {preset.label}
        </span>
        {active ? (
          <span
            className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full"
            style={{ backgroundColor: palette.accent, color: palette.canvas }}
          >
            <Check size={10} strokeWidth={3} />
          </span>
        ) : null}
      </div>
      <div className="mt-2 flex gap-1">
        {swatches.map((color, index) => (
          <span
            key={`${preset.id}-${index}`}
            className="h-3 flex-1 rounded-[2px]"
            style={{ backgroundColor: color }}
          />
        ))}
      </div>
      <div
        className="mono mt-1.5 flex items-center justify-between text-[9px]"
        style={{ color: palette.muted }}
      >
        <span>Aa text</span>
        <span>{palette.accent}</span>
      </div>
    </button>
  )
}

function addUniqueTag(values: string[], raw: string): string[] {
  const value = raw.trim()
  if (!value) return values
  if (values.some(existing => existing.toLowerCase() === value.toLowerCase())) return values
  return [...values, value]
}

function TagInputField({
  title,
  description,
  values,
  placeholder,
  onChange,
}: {
  title: string
  description: string
  values: string[]
  placeholder: string
  onChange: (next: string[]) => void
}) {
  const [draft, setDraft] = useState('')

  const commit = () => {
    const next = addUniqueTag(values, draft)
    if (next !== values) onChange(next)
    setDraft('')
  }

  const remove = (value: string) => {
    onChange(values.filter(existing => existing.toLowerCase() !== value.toLowerCase()))
  }

  return (
    <Field label={title} hint={description}>
      <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-2 py-1.5 focus-within:border-[var(--accent-border)]">
        {values.map(value => (
          <span
            key={value}
            className="mono inline-flex max-w-full items-center gap-1 rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-1.5 py-0.5 text-[10.5px] text-[var(--text-primary)]"
          >
            <span className="truncate" title={value}>
              {value}
            </span>
            <button
              type="button"
              aria-label={`Remove ${value}`}
              onClick={() => remove(value)}
              className="text-[var(--text-muted)] hover:text-[var(--text-primary)]"
            >
              ×
            </button>
          </span>
        ))}
        <input
          value={draft}
          onChange={event => setDraft(event.target.value)}
          onBlur={() => {
            if (draft.trim()) commit()
          }}
          onKeyDown={event => {
            if (event.key === 'Enter') {
              event.preventDefault()
              if (draft.trim()) commit()
              return
            }
            if (event.key === ',') {
              event.preventDefault()
              if (draft.trim()) commit()
              return
            }
            if (event.key === ' ') {
              const trimmedDraft = draft.trimStart()
              const regexOpen =
                trimmedDraft.startsWith('/') && !trimmedDraft.slice(1).includes('/')
              if (!regexOpen) {
                if (draft.trim()) {
                  event.preventDefault()
                  commit()
                }
              }
              return
            }
            if (event.key === 'Backspace' && draft === '' && values.length > 0) {
              onChange(values.slice(0, -1))
            }
          }}
          placeholder={values.length === 0 ? placeholder : ''}
          className="mono min-w-[10rem] flex-1 bg-transparent text-[11.5px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
          spellCheck={false}
        />
      </div>
    </Field>
  )
}

function AllowlistField({
  title,
  description,
  options,
  values,
  placeholder,
  onChange,
}: {
  title: string
  description: string
  options: { value: string; label: string }[]
  values: string[]
  placeholder: string
  onChange: (next: string[]) => void
}) {
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState(false)
  const containerRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const handlePointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', handlePointerDown)
    return () => document.removeEventListener('mousedown', handlePointerDown)
  }, [open])

  const isSelected = (value: string) =>
    values.some(existing => existing.toLowerCase() === value.toLowerCase())

  const labelFor = (value: string) =>
    options.find(option => option.value.toLowerCase() === value.toLowerCase())?.label ?? value

  const toggle = (value: string) => {
    onChange(
      isSelected(value)
        ? values.filter(existing => existing.toLowerCase() !== value.toLowerCase())
        : [...values, value],
    )
  }

  const remove = (value: string) => {
    onChange(values.filter(existing => existing.toLowerCase() !== value.toLowerCase()))
  }

  const commitCustom = () => {
    const raw = query.trim()
    if (!raw) return
    const match = options.find(
      option =>
        option.value.toLowerCase() === raw.toLowerCase() ||
        option.label.toLowerCase() === raw.toLowerCase(),
    )
    const value = match ? match.value : raw
    if (!isSelected(value)) onChange([...values, value])
    setQuery('')
  }

  const needle = query.trim().toLowerCase()
  const filteredOptions = options.filter(option =>
    needle
      ? option.label.toLowerCase().includes(needle) || option.value.toLowerCase().includes(needle)
      : true,
  )

  return (
    <Field label={title} hint={description}>
      <div ref={containerRef} className="relative">
        <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-2 py-1.5 focus-within:border-[var(--accent-border)]">
          {values.map(value => (
            <span
              key={value}
              className="mono inline-flex max-w-full items-center gap-1 rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-1.5 py-0.5 text-[10.5px] text-[var(--text-primary)]"
            >
              <span className="truncate" title={labelFor(value)}>
                {labelFor(value)}
              </span>
              <button
                type="button"
                aria-label={`Remove ${labelFor(value)}`}
                onClick={() => remove(value)}
                className="text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              >
                ×
              </button>
            </span>
          ))}
          <input
            value={query}
            onChange={event => {
              setQuery(event.target.value)
              setOpen(true)
            }}
            onFocus={() => setOpen(true)}
            onKeyDown={event => {
              if (event.key === 'Enter') {
                event.preventDefault()
                commitCustom()
              } else if (event.key === 'Escape') {
                setOpen(false)
              }
            }}
            placeholder={placeholder}
            className="mono min-w-[10rem] flex-1 bg-transparent text-[11.5px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
            spellCheck={false}
          />
        </div>
        {open ? (
          <div className="absolute z-20 mt-1 max-h-52 w-full overflow-y-auto rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] p-1 shadow-lg">
            {filteredOptions.length > 0 ? (
              filteredOptions.map(option => {
                const selected = isSelected(option.value)
                return (
                  <button
                    key={option.value}
                    type="button"
                    onClick={() => toggle(option.value)}
                    className={cn(
                      'focus-ring flex w-full items-center gap-1.5 rounded px-2 py-1.5 text-left text-[11px] transition-colors',
                      selected
                        ? 'bg-[var(--accent-tint)] text-[var(--text-primary)]'
                        : 'text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]',
                    )}
                    title={option.label}
                  >
                    <span className="w-3 shrink-0 text-[var(--accent)]">
                      {selected ? '✓' : ''}
                    </span>
                    <span className="truncate">{option.label}</span>
                  </button>
                )
              })
            ) : needle ? (
              <div className="px-2 py-1.5 text-[10.5px] text-[var(--text-muted)]">
                Press Enter to add “{query.trim()}”
              </div>
            ) : (
              <div className="px-2 py-1.5 text-[10.5px] text-[var(--text-muted)]">
                No options available
              </div>
            )}
          </div>
        ) : null}
      </div>
    </Field>
  )
}

export default function SettingsView({
  section,
  onSectionChange,
  onClose,
}: {
  section: SettingsSectionId
  onSectionChange: (section: SettingsSectionId) => void
  onClose: () => void
}) {
  const {
    snapshot,
    run,
    runCaptured,
    openTour,
    openVaultModal,
    notify,
    confirm,
    updateState,
    checkingUpdates,
    checkForUpdates,
    openUpdateModal,
    installInfo,
    externalUpdate,
    upgradingPackageManager,
    packageManagerUpgradeResult,
    runPackageManagerUpgrade,
    restartApp,
  } = useWorkspace()
  const { t } = useI18n()
  const settings = snapshot.settings
  const [customBg, setCustomBg] = useState(settings.customBg ?? '')
  const [customText, setCustomText] = useState(settings.customText ?? '')
  const [filenameTemplate, setFilenameTemplate] = useState(settings.filenameTemplate)
  const [mcpSettings, setMcpSettings] = useState<McpSettingsDto | null>(null)
  const [mcpBuiltinFilters, setMcpBuiltinFilters] = useState<BuiltinFilterRuleDto[]>([])
  const [mcpBuiltinsError, setMcpBuiltinsError] = useState<string | null>(null)
  const [expandedPresets, setExpandedPresets] = useState<Set<string>>(new Set())
  const [mcpLoading, setMcpLoading] = useState(false)
  const [mcpError, setMcpError] = useState<string | null>(null)
  const [copiedUpgradeCommand, setCopiedUpgradeCommand] = useState(false)
  const [unlockingScheme, setUnlockingScheme] = useState<string | null>(null)

  const unlockProvider = async (providerId: string, providerName: string) => {
    if (unlockingScheme) return
    setUnlockingScheme(providerId)
    try {
      if (providerId === 'op') {
        notify('Approve the 1Password prompt to sign in…')
        await api.unlockSecretProvider('op')
        await run(api.probeProviders())
        notify('1Password signed in', 'success')
      } else {
        await api.unlockSecretProvider(providerId)
        notify(`Opened ${providerName} unlock in your terminal`, 'success')
      }
    } catch (cause: unknown) {
      notify(cause instanceof Error ? cause.message : String(cause), 'error')
    } finally {
      setUnlockingScheme(null)
    }
  }

  const activeVaultRoot = snapshot.activeVault.root
  const activeVaultSummary = snapshot.vaults.find(row => row.root === activeVaultRoot)
  const [signatureStatus, setSignatureStatus] = useState<ManifestSignatureStatusDto | null>(null)
  const [signatureError, setSignatureError] = useState<string | null>(null)
  const [verifying, setVerifying] = useState(false)
  const [recipients, setRecipients] = useState<VaultRecipientDto[]>([])
  const [recipientsLoading, setRecipientsLoading] = useState(false)
  const [recipientsError, setRecipientsError] = useState<string | null>(null)
  const [recipientsRefresh, setRecipientsRefresh] = useState(0)
  const [recipientId, setRecipientId] = useState('')
  const [publicKeyJson, setPublicKeyJson] = useState('')
  const [recipientFormError, setRecipientFormError] = useState<string | null>(null)
  const [recipientSubmitting, setRecipientSubmitting] = useState(false)
  const [rotateVmk, setRotateVmk] = useState(false)
  const [rotatePassphrase, setRotatePassphrase] = useState('')
  const [aiBundle, setAiBundle] = useState<AiTerminalSettingsBundleDto | null>(null)
  const [aiLoading, setAiLoading] = useState(false)
  const [aiError, setAiError] = useState<string | null>(null)

  useEffect(() => {
    setSignatureStatus(null)
    setSignatureError(null)
    setRecipients([])
    setRecipientsError(null)
    setRecipientId('')
    setPublicKeyJson('')
    setRecipientFormError(null)
    setRotateVmk(false)
    setRotatePassphrase('')
  }, [activeVaultRoot])

  useEffect(() => {
    if (section !== 'security') return
    let cancelled = false
    setRecipientsLoading(true)
    setRecipientsError(null)
    api
      .listVaultRecipients()
      .then(list => {
        if (cancelled) return
        setRecipients(list)
        setRecipientsLoading(false)
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setRecipientsError(cause instanceof Error ? cause.message : String(cause))
        setRecipientsLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [section, activeVaultRoot, recipientsRefresh])

  const verifySignature = async () => {
    setVerifying(true)
    setSignatureError(null)
    try {
      const result = await api.verifyVaultSignature()
      setSignatureStatus(result)
    } catch (cause) {
      setSignatureError(cause instanceof Error ? cause.message : String(cause))
    } finally {
      setVerifying(false)
    }
  }

  const addRecipient = async () => {
    const id = recipientId.trim()
    const key = publicKeyJson.trim()
    if (!id || !key) {
      setRecipientFormError(t('vaultSecurity.recipientFieldsRequired'))
      return
    }
    setRecipientFormError(null)
    setRecipientSubmitting(true)
    try {
      const { snapshot: next, error } = await runCaptured(api.addVaultRecipient(id, key))
      if (error) {
        setRecipientFormError(error)
        return
      }
      if (next) {
        setRecipientId('')
        setPublicKeyJson('')
        setRecipientsRefresh(value => value + 1)
      }
    } finally {
      setRecipientSubmitting(false)
    }
  }

  const removeRecipient = (recipient: VaultRecipientDto) => {
    confirm({
      title: t('vaultSecurity.removeTitle', { id: recipient.recipientId }),
      description: t('vaultSecurity.removeDescription'),
      confirmLabel: t('vaultSecurity.removeConfirm'),
      tone: 'danger',
      action: async () => {
        if (rotateVmk && snapshot.activeVault.encrypted && !rotatePassphrase.trim()) {
          notify(t('vaultSecurity.passphraseRequired'), 'error')
          return
        }
        const { error } = await runCaptured(
          api.removeVaultRecipient(
            recipient.recipientId,
            rotateVmk,
            rotateVmk ? rotatePassphrase : null,
          ),
        )
        if (error) {
          notify(error, 'error')
          return
        }
        setRotatePassphrase('')
        setRecipientsRefresh(value => value + 1)
      },
    })
  }

  useEffect(() => {
    setCustomBg(settings.customBg ?? '')
    setCustomText(settings.customText ?? '')
  }, [settings.customBg, settings.customText])

  useEffect(() => {
    setFilenameTemplate(settings.filenameTemplate)
  }, [settings.filenameTemplate])

  useEffect(() => {
    if (section !== 'ai-terminal') return
    let cancelled = false
    setAiLoading(true)
    setAiError(null)
    api
      .getAiTerminalSettings()
      .then(loaded => {
        if (cancelled) return
        setAiBundle(loaded)
        setAiLoading(false)
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setAiError(cause instanceof Error ? cause.message : String(cause))
        setAiLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [section])

  const persistAiSettings = (next: AiTerminalSettingsDto) => {
    setAiError(null)
    api
      .saveAiTerminalSettings(next)
      .then(saved => {
        setAiBundle(saved)
        notify('AI Terminal settings saved', 'success')
      })
      .catch((cause: unknown) => {
        const message = cause instanceof Error ? cause.message : String(cause)
        setAiError(message)
        notify(message, 'error')
      })
  }

  useEffect(() => {
    if (section !== 'mcp') return
    let cancelled = false
    setMcpLoading(true)
    setMcpError(null)
    api
      .getMcpSettings()
      .then(loaded => {
        if (cancelled) return
        setMcpSettings(loaded)
        setMcpLoading(false)
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setMcpError(cause instanceof Error ? cause.message : String(cause))
        setMcpLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [section])

  useEffect(() => {
    if (section !== 'mcp') return
    let cancelled = false
    setMcpBuiltinsError(null)
    api
      .getMcpBuiltinFilters()
      .then(rules => {
        if (cancelled) return
        setMcpBuiltinFilters(rules)
      })
      .catch((cause: unknown) => {
        if (cancelled) return
        setMcpBuiltinsError(cause instanceof Error ? cause.message : String(cause))
      })
    return () => {
      cancelled = true
    }
  }, [section])

  const persistMcp = (next: McpSettingsDto) => {
    setMcpSettings(next)
    setMcpError(null)
    api
      .saveMcpSettings(next)
      .then(saved => setMcpSettings(saved))
      .catch((cause: unknown) => {
        const message = cause instanceof Error ? cause.message : String(cause)
        setMcpError(message)
        notify(message, 'error')
      })
  }

  const updateNetworkFilters = (patch: Partial<McpSettingsDto['network_filters']>) => {
    if (!mcpSettings) return
    persistMcp({
      ...mcpSettings,
      network_filters: { ...mcpSettings.network_filters, ...patch },
    })
  }

  const togglePreset = (preset: string, enabled: boolean) => {
    if (!mcpSettings) return
    const current = mcpSettings.network_filters.enabled_presets
    updateNetworkFilters({
      enabled_presets: enabled
        ? Array.from(new Set([...current, preset]))
        : current.filter(item => item !== preset),
    })
  }

  const toggleBuiltinRule = (ruleId: string, enabled: boolean) => {
    if (!mcpSettings) return
    const current = mcpSettings.network_filters.disabled_builtin_ids
    updateNetworkFilters({
      disabled_builtin_ids: enabled
        ? current.filter(item => item !== ruleId)
        : Array.from(new Set([...current, ruleId])),
    })
  }

  const togglePresetExpanded = (preset: string) => {
    setExpandedPresets(previous => {
      const next = new Set(previous)
      if (next.has(preset)) next.delete(preset)
      else next.add(preset)
      return next
    })
  }

  const groupedBuiltinFilters = (() => {
    const groups = new Map<
      string,
      { preset: string; vendorLabel: string; rules: BuiltinFilterRuleDto[] }
    >()
    for (const rule of mcpBuiltinFilters) {
      let group = groups.get(rule.preset)
      if (!group) {
        group = { preset: rule.preset, vendorLabel: rule.vendor_label, rules: [] }
        groups.set(rule.preset, group)
      }
      group.rules.push(rule)
    }
    return Array.from(groups.values())
  })()

  const mcpSnippet = (() => {
    if (!mcpSettings) return ''
    const args = ['mcp', '--enable']
    if (mcpSettings.allow_write) args.push('--allow-write')
    if (mcpSettings.allow_ssh) args.push('--allow-ssh')
    args.push('--ssh-mode', mcpSettings.ssh_mode)
    for (const tag of mcpSettings.allowed_tags) args.push('--allow-tag', tag)
    for (const folder of mcpSettings.allowed_folders) args.push('--allow-folder', folder)
    for (const vault of mcpSettings.allowed_vaults) args.push('--allow-vault', vault)
    for (const connection of mcpSettings.allowed_connections) {
      args.push('--allow-connection', connection)
    }
    return JSON.stringify(
      {
        mcpServers: {
          pylora: {
            command: 'pylora',
            args,
          },
        },
      },
      null,
      2,
    )
  })()

  const patchSettings = (patch: SettingsPatchInput) => {
    void run(api.updateSettings(patch))
  }

  const appVersionLabel = `v${settings.appVersion.replace(/^v/, '')}`
  const effectiveInstallInfo = updateState?.installInfo ?? installInfo
  const installModeLabel =
    effectiveInstallInfo?.installMode === 'package-manager'
      ? 'System package manager'
      : effectiveInstallInfo?.installMode === 'in-app'
        ? 'In-app auto-update'
        : 'Detected on check'
  const copyUpgradeCommand = (command: string) => {
    if (!navigator.clipboard) {
      notify('Clipboard API is unavailable', 'error')
      return
    }
    void navigator.clipboard
      .writeText(command)
      .then(() => {
        setCopiedUpgradeCommand(true)
        window.setTimeout(() => setCopiedUpgradeCommand(false), 1600)
      })
      .catch(() => notify('Could not access the clipboard', 'error'))
  }
  const skippedVersionLabel = settings.skippedUpdateVersion
    ? `v${settings.skippedUpdateVersion.replace(/^v/, '')}`
    : null

  return (
    <section className="flex min-w-0 flex-1 flex-col bg-[var(--bg-canvas)]">
      <PaneHeader title="Settings" onClose={onClose} />

      <div className="flex min-h-0 flex-1">
        <div className="flex w-[226px] shrink-0 flex-col border-r border-[var(--border-color)] bg-[var(--bg-panel)]">
          <nav className="flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto p-2">
            {SECTIONS.map(item => {
              const Icon = item.icon
              const active = section === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSectionChange(item.id)}
                  className={cn(
                    'focus-ring flex items-start gap-2.5 rounded-md px-2.5 py-2 text-left transition-colors',
                    active
                      ? 'bg-[var(--accent-tint)] text-[var(--text-primary)]'
                      : 'text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]',
                  )}
                >
                  <Icon
                    size={15}
                    className={cn('mt-0.5 shrink-0', active ? 'text-[var(--accent)]' : '')}
                  />
                  <span className="min-w-0">
                    <span className="block truncate text-[12.5px] font-medium">{item.label}</span>
                    <span className="mt-0.5 block truncate text-[10px] text-[var(--text-muted)]">
                      {item.description}
                    </span>
                  </span>
                </button>
              )
            })}
          </nav>
          <div className="space-y-1 border-t border-[var(--border-color)] p-2">
            <button
              type="button"
              onClick={openTour}
              className="flex h-8 w-full items-center gap-2 rounded-md px-2.5 text-[12px] text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
            >
              <ChevronLeft size={13} />
              Replay welcome guide
            </button>
            <button
              type="button"
              onClick={() => openVaultModal('vault-settings')}
              className="flex h-8 w-full items-center gap-2 rounded-md px-2.5 text-[12px] text-[var(--text-muted)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
            >
              <Lock size={13} />
              Vault settings
            </button>
          </div>
        </div>

        <div className="flex min-w-0 flex-1 flex-col">
          <div className="min-h-0 flex-1 overflow-y-auto">
            <div className="mx-auto max-w-[860px] space-y-4 px-6 py-5">
              <div className="min-w-0">
                <h2 className="truncate text-[13.5px] font-semibold tracking-tight">
                  {SECTION_COPY[section].title}
                </h2>
                <p className="text-[11px] text-[var(--text-muted)]">
                  {SECTION_COPY[section].description}
                </p>
              </div>
            {section === 'appearance' ? (
              <>
                <Card>
                  <h3 className="mb-2 flex items-center gap-1.5 text-[13px] font-semibold">
                    <Languages size={14} className="text-[var(--accent)]" />
                    {t('settings.language')}
                  </h3>
                  <Select
                    id="settings-language"
                    ariaLabel={t('settings.language')}
                    value={settings.locale ?? 'en'}
                    onValueChange={value => patchSettings({ locale: value })}
                    options={SUPPORTED_LOCALES.map(locale => ({
                      value: locale.code,
                      label: locale.label,
                    }))}
                  />
                  <p className="mt-1.5 text-[11px] leading-snug text-[var(--text-muted)]">
                    {t('settings.languageHint')}
                  </p>
                </Card>

                <div>
                  <div className="mb-2 flex items-end justify-between">
                    <div>
                      <h3 className="text-[13px] font-semibold">Theme preset</h3>
                      <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                        Applied immediately to every pane and modal.
                      </p>
                    </div>
                    <Badge tone="accent">{settings.presets.length} palettes</Badge>
                  </div>
                  <div className="grid grid-cols-2 gap-2 md:grid-cols-3 xl:grid-cols-4">
                    {settings.presets.map(preset => (
                      <ThemeCard
                        key={preset.id}
                        preset={preset}
                        active={settings.themePreset === preset.id}
                        onSelect={() => patchSettings({ themePreset: preset.id })}
                      />
                    ))}
                  </div>
                </div>

                <Card>
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <Field label="Font family" htmlFor="settings-font" hint="Applied across the shell.">
                      <Select
                        id="settings-font"
                        value={settings.fontFamily ?? ''}
                        onValueChange={value => patchSettings({ fontFamily: value })}
                        options={[
                          { value: '', label: 'System default' },
                          ...settings.fontFamilies.map(family => ({ value: family, label: family })),
                        ]}
                      />
                    </Field>
                    <Field label="Base font size" htmlFor="settings-font-size" hint="10–20 px.">
                      <input
                        id="settings-font-size"
                        type="number"
                        min={10}
                        max={20}
                        value={settings.fontSize}
                        onChange={event => {
                          const value = Number.parseInt(event.target.value, 10)
                          if (Number.isFinite(value) && value >= 10 && value <= 20) {
                            patchSettings({ fontSize: value })
                          }
                        }}
                        className={inputClass}
                      />
                    </Field>
                    <Field
                      label="Custom background"
                      htmlFor="settings-bg"
                      hint="Hex override; leave empty to use the preset."
                    >
                      <div className="flex items-center gap-2">
                        <input
                          type="color"
                          value={settings.customBg ?? settings.activePalette.canvas}
                          onChange={event => patchSettings({ customBg: event.target.value })}
                          className="h-9 w-10 shrink-0 cursor-pointer rounded border border-[var(--border-color)] bg-transparent p-0.5"
                          aria-label="Background colour picker"
                        />
                        <input
                          id="settings-bg"
                          value={customBg}
                          onChange={event => setCustomBg(event.target.value)}
                          onBlur={() => {
                            if (customBg.trim() !== (settings.customBg ?? '')) {
                              patchSettings({ customBg: customBg.trim() })
                            }
                          }}
                          onKeyDown={event => {
                            if (event.key === 'Enter') event.currentTarget.blur()
                          }}
                          placeholder="#0d1117"
                          className={cn(inputClass, 'mono')}
                          spellCheck={false}
                        />
                      </div>
                    </Field>
                    <Field
                      label="Custom text"
                      htmlFor="settings-text"
                      hint="Hex override; leave empty to use the preset."
                    >
                      <div className="flex items-center gap-2">
                        <input
                          type="color"
                          value={settings.customText ?? settings.activePalette.text}
                          onChange={event => patchSettings({ customText: event.target.value })}
                          className="h-9 w-10 shrink-0 cursor-pointer rounded border border-[var(--border-color)] bg-transparent p-0.5"
                          aria-label="Text colour picker"
                        />
                        <input
                          id="settings-text"
                          value={customText}
                          onChange={event => setCustomText(event.target.value)}
                          onBlur={() => {
                            if (customText.trim() !== (settings.customText ?? '')) {
                              patchSettings({ customText: customText.trim() })
                            }
                          }}
                          onKeyDown={event => {
                            if (event.key === 'Enter') event.currentTarget.blur()
                          }}
                          placeholder="#e6edf3"
                          className={cn(inputClass, 'mono')}
                          spellCheck={false}
                        />
                      </div>
                    </Field>
                  </div>
                  <div className="mt-3 flex items-center justify-between border-t border-[var(--border-color)]/60 pt-3">
                    <p className="text-[10.5px] text-[var(--text-muted)]">
                      Accent luminance chooses a readable button foreground automatically.
                    </p>
                    <Button
                      variant="ghost"
                      size="xs"
                      onClick={() => {
                        patchSettings({
                          themePreset: 'pylora-dark',
                          fontFamily: '',
                          fontSize: 13,
                          customBg: '',
                          customText: '',
                        })
                      }}
                    >
                      Reset appearance
                    </Button>
                  </div>
                </Card>
              </>
            ) : null}

            {section === 'terminal' ? (
              <>
                <Card>
                  <Field
                    label="Preferred terminal emulator"
                    htmlFor="settings-terminal"
                    hint="Auto-detect prefers Ghostty, then WezTerm, Kitty, Alacritty and Foot."
                  >
                    <Select
                      id="settings-terminal"
                      value={settings.preferredTerminal ?? ''}
                      onValueChange={value => patchSettings({ preferredTerminal: value })}
                      options={[
                        { value: '', label: 'Auto-detect' },
                        ...settings.availableTerminals.map(terminal => ({
                          value: terminal.id,
                          label: terminal.label,
                        })),
                      ]}
                    />
                  </Field>
                </Card>

                <Card>
                  <div className="flex items-center justify-between">
                    <h3 className="text-[13px] font-semibold">Detected on this machine</h3>
                    <Badge tone={settings.availableTerminals.length > 0 ? 'green' : 'amber'}>
                      {settings.availableTerminals.length} found
                    </Badge>
                  </div>
                  <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {settings.availableTerminals.map(terminal => {
                      const selected =
                        settings.preferredTerminal === terminal.id ||
                        (settings.preferredTerminal === null &&
                          settings.availableTerminals[0]?.id === terminal.id)
                      return (
                        <button
                          key={terminal.id}
                          type="button"
                          onClick={() => patchSettings({ preferredTerminal: terminal.id })}
                          className={cn(
                            'flex items-center gap-2.5 rounded-md border px-3 py-2 text-left transition-colors',
                            selected
                              ? 'border-[var(--accent-border)] bg-[var(--accent-tint)]'
                              : 'border-[var(--border-color)] bg-[var(--bg-canvas)] hover:border-[var(--accent-border)]',
                          )}
                        >
                          <Terminal
                            size={14}
                            className={selected ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]'}
                          />
                          <span className="min-w-0 flex-1">
                            <span className="block truncate text-[12px] font-medium">
                              {terminal.label}
                            </span>
                            <span className="mono block truncate text-[10px] text-[var(--text-muted)]">
                              {terminal.id}
                            </span>
                          </span>
                          {selected ? <Check size={14} className="text-[var(--accent)]" /> : null}
                        </button>
                      )
                    })}
                  </div>
                  {settings.availableTerminals.length === 0 ? (
                    <p className="mt-2 text-[11.5px] text-[var(--text-muted)]">
                      No supported terminal was found in PATH. Install Ghostty, WezTerm, Kitty,
                      Alacritty or Foot.
                    </p>
                  ) : null}
                </Card>

                <Card>
                  <div className="mb-2">
                    <h3 className="text-[13px] font-semibold">Keep-Alive &amp; Switch Idle Timeout</h3>
                    <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                      Keep SSH and network switch VTY sessions open while you work, while still
                      letting unattended sessions time out securely.
                    </p>
                  </div>
                  <SettingRow
                    title="SSH transport keep-alive"
                    description="Sends OpenSSH ServerAliveInterval probes to keep connections alive through NAT and firewalls."
                  >
                    <div className="w-36">
                      <Select
                        id="settings-ssh-keepalive"
                        ariaLabel="SSH transport keep-alive"
                        value={String(settings.sshKeepaliveIntervalSecs)}
                        onValueChange={value =>
                          patchSettings({ sshKeepaliveIntervalSecs: Number.parseInt(value, 10) })
                        }
                        options={[
                          { value: '0', label: 'Off' },
                          { value: '15', label: 'Every 15 s' },
                          { value: '30', label: 'Every 30 s' },
                          { value: '60', label: 'Every 60 s' },
                          { value: '120', label: 'Every 120 s' },
                        ]}
                      />
                    </div>
                  </SettingRow>
                  <SettingRow
                    title="Switch / network device anti-idle (PTY NUL)"
                    description="Sends a harmless NUL byte on idle PTY sessions so switches (Cisco, Huawei, Juniper, etc.) do not drop VTY sessions while active. Can also be overridden per connection."
                  >
                    <Switch
                      checked={settings.ptyAntiIdleEnabled}
                      onCheckedChange={value => patchSettings({ ptyAntiIdleEnabled: value })}
                      label="Switch anti-idle keep-alive"
                    />
                  </SettingRow>
                  <SettingRow
                    title="Pause keep-alive after idle period"
                    description="Stops sending anti-idle bytes after this period without keyboard activity so abandoned sessions still time out on the remote switch or host."
                  >
                    <div className="w-36">
                      <Select
                        id="settings-keepalive-max-idle"
                        ariaLabel="Pause keep-alive after idle period"
                        value={String(settings.keepaliveMaxIdleMins)}
                        onValueChange={value =>
                          patchSettings({ keepaliveMaxIdleMins: Number.parseInt(value, 10) })
                        }
                        options={[
                          { value: '15', label: '15 min' },
                          { value: '30', label: '30 min' },
                          { value: '60', label: '60 min' },
                          { value: '120', label: '2 hours' },
                          { value: '240', label: '4 hours' },
                          { value: '0', label: 'Never pause' },
                        ]}
                      />
                    </div>
                  </SettingRow>
                </Card>

                <Card>
                  <h3 className="text-[13px] font-semibold">Handoff model</h3>
                  <p className="mt-1 text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                    Standard launches build an argument-only launch spec and hand it to your
                    external terminal (Ghostty, Alacritty, Kitty, WezTerm, Foot, Windows Terminal
                    or macOS Terminal), keeping your native profile and keybindings intact. RDP
                    goes to FreeRDP/mstsc/Remmina and VNC to TigerVNC. For AI-guided workflows,
                    open any SSH connection or local shell in the built-in AI-Assisted Terminal.
                  </p>
                </Card>
              </>
            ) : null}

            {section === 'logging' ? (
              <>
                <Card className="p-4">
                  <h3 className="mb-1 text-[13px] font-semibold">Artefacts</h3>
                  <SettingRow
                    title="Session logging"
                    description="Record launched sessions with the built-in session recorder."
                  >
                    <Switch
                      checked={settings.defaultLogging}
                      onCheckedChange={value => patchSettings({ defaultLogging: value })}
                      label="Default session logging"
                    />
                  </SettingRow>
                  <SettingRow
                    title="Replay capture (.cast)"
                    description="Save a replayable recording alongside the clean log and raw capture."
                  >
                    <Switch
                      checked={settings.recordCast}
                      onCheckedChange={value => patchSettings({ recordCast: value })}
                      label="Replay capture"
                    />
                  </SettingRow>
                  <SettingRow
                    title="Secret redaction"
                    description="Scrub known secrets and token/password patterns from transcripts."
                  >
                    <Switch
                      checked={settings.redactSecrets}
                      onCheckedChange={value => patchSettings({ redactSecrets: value })}
                      label="Secret redaction"
                    />
                  </SettingRow>
                </Card>

                <Card>
                  <h3 className="text-[13px] font-semibold">Folder layout</h3>
                  <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                    Choose how sessions are grouped under the log directory.
                  </p>
                  <div className="mt-3 flex items-center gap-0.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-0.5">
                    {(
                      [
                        ['year-month', 'Year / Month (YYYY/MM)'],
                        ['flat', 'Flat'],
                      ] as const
                    ).map(([value, label]) => (
                      <button
                        key={value}
                        type="button"
                        onClick={() => patchSettings({ logLayout: value })}
                        className={cn(
                          'focus-ring h-8 flex-1 rounded px-2 text-[11.5px] font-medium transition-colors',
                          settings.logLayout === value
                            ? 'bg-[var(--bg-surface)] text-[var(--text-primary)]'
                            : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
                        )}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </Card>

                <Card>
                  <Field
                    label="Filename template"
                    htmlFor="settings-filename"
                    hint="Placeholders: {timestamp}, {name}, {host}, {id}."
                  >
                    <input
                      id="settings-filename"
                      value={filenameTemplate}
                      onChange={event => setFilenameTemplate(event.target.value)}
                      onBlur={() => {
                        if (filenameTemplate !== settings.filenameTemplate) {
                          patchSettings({ filenameTemplate })
                        }
                      }}
                      onKeyDown={event => {
                        if (event.key === 'Enter') event.currentTarget.blur()
                      }}
                      className={cn(inputClass, 'mono')}
                      spellCheck={false}
                    />
                  </Field>
                </Card>

                <Card>
                  <div className="flex items-center justify-between">
                    <div className="min-w-0">
                      <h3 className="flex items-center gap-1.5 text-[13px] font-semibold">
                        <Folder size={13} className="text-[var(--text-muted)]" />
                        Log directory
                      </h3>
                      <p className="mono mt-1 break-all text-[10.5px] text-[var(--text-muted)]">
                        {settings.logDir}
                      </p>
                    </div>
                    <Button
                      variant="secondary"
                      size="xs"
                      className="shrink-0"
                      onClick={() => {
                        void run(api.openLogsFolder())
                      }}
                    >
                      <ExternalLink size={12} />
                      Open folder
                    </Button>
                  </div>
                  <div className="mt-2 flex items-center gap-2">
                    <Badge tone="green">Private · outside Git vaults</Badge>
                    <Badge>{settings.logLayout === 'flat' ? 'Flat layout' : 'YYYY/MM layout'}</Badge>
                  </div>
                </Card>
              </>
            ) : null}

            {section === 'security' ? (
              <>
                <Card>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <h3 className="flex items-center gap-1.5 text-[13px] font-semibold">
                        <ShieldCheck size={14} className="text-[var(--green)]" />
                        {t('vaultSecurity.signatureTitle')}
                      </h3>
                      <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                        {t('vaultSecurity.signatureDescription')}
                      </p>
                    </div>
                    <Badge
                      tone={
                        (signatureStatus?.status ??
                          activeVaultSummary?.manifestSignatureStatus ??
                          'unsigned') === 'verified'
                          ? 'green'
                          : (signatureStatus?.status ??
                                activeVaultSummary?.manifestSignatureStatus ??
                                'unsigned') === 'unpinned'
                            ? 'amber'
                            : (signatureStatus?.status ??
                                  activeVaultSummary?.manifestSignatureStatus ??
                                  'unsigned') === 'invalid'
                              ? 'red'
                              : 'neutral'
                      }
                    >
                      {t(
                        `vaultSecurity.${
                          signatureStatus?.status ??
                          activeVaultSummary?.manifestSignatureStatus ??
                          'unsigned'
                        }`,
                      )}
                    </Badge>
                  </div>
                  <div className="mt-3 space-y-1.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5 text-[11.5px]">
                    <p className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[var(--text-muted)]">
                        {t('vaultSecurity.signer')}:
                      </span>
                      <span className="mono">
                        {signatureStatus?.signerId ??
                          activeVaultSummary?.manifestSignerId ??
                          '—'}
                      </span>
                    </p>
                    {signatureStatus?.fingerprint ? (
                      <p className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[var(--text-muted)]">
                          {t('vaultSecurity.fingerprint')}:
                        </span>
                        <span className="mono break-all">{signatureStatus.fingerprint}</span>
                      </p>
                    ) : null}
                    <p className="text-[var(--text-muted)]">
                      {signatureStatus?.detail ?? t('vaultSecurity.noDetail')}
                    </p>
                  </div>
                  {signatureError ? (
                    <div className="mt-2">
                      <FormError message={signatureError} />
                    </div>
                  ) : null}
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0 text-[11px] text-[var(--text-muted)]">
                      <Badge tone={snapshot.activeVault.encrypted ? 'green' : 'amber'}>
                        {snapshot.activeVault.encrypted
                          ? t('settings.encryptionOn')
                          : t('settings.encryptionOff')}
                      </Badge>
                    </div>
                    <Button
                      variant="secondary"
                      size="xs"
                      disabled={verifying}
                      onClick={() => void verifySignature()}
                    >
                      {verifying ? (
                        <Loader2 size={12} className="animate-spin" />
                      ) : (
                        <ShieldCheck size={12} />
                      )}
                      {verifying
                        ? t('vaultSecurity.verifying')
                        : t('vaultSecurity.verify')}
                    </Button>
                  </div>
                </Card>

                <Card>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <h3 className="flex items-center gap-1.5 text-[13px] font-semibold">
                        <UserPlus size={14} className="text-[var(--accent)]" />
                        {t('vaultSecurity.teamAccessTitle')}
                      </h3>
                      <p className="mt-0.5 text-[11px] leading-snug text-[var(--text-muted)]">
                        {t('vaultSecurity.teamAccessDescription')}
                      </p>
                    </div>
                    <Button
                      variant="ghost"
                      size="xs"
                      disabled={recipientsLoading}
                      onClick={() => setRecipientsRefresh(value => value + 1)}
                    >
                      <RefreshCw size={12} className={recipientsLoading ? 'animate-spin' : undefined} />
                      {t('vaultSecurity.refreshRecipients')}
                    </Button>
                  </div>

                  <div className="mt-3 overflow-hidden rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)]">
                    {recipientsLoading && recipients.length === 0 ? (
                      <p className="flex items-center gap-2 px-3 py-3 text-[11.5px] text-[var(--text-muted)]">
                        <Loader2 size={12} className="animate-spin text-[var(--accent)]" />
                        {t('vaultSecurity.loadingRecipients')}
                      </p>
                    ) : recipients.length > 0 ? (
                      recipients.map(recipient => (
                        <div
                          key={recipient.recipientId}
                          className="flex items-start justify-between gap-3 border-b border-[var(--border-color)]/60 px-3 py-2.5 last:border-b-0"
                        >
                          <div className="min-w-0">
                            <p className="truncate text-[12.5px] font-medium">
                              {recipient.recipientId}
                            </p>
                            <p className="mono mt-0.5 break-all text-[10.5px] text-[var(--text-muted)]">
                              {recipient.publicKeyFingerprint}
                            </p>
                            {recipient.createdAt ? (
                              <p className="mt-0.5 text-[10.5px] text-[var(--text-muted)]">
                                {formatIsoTimestamp(recipient.createdAt)}
                              </p>
                            ) : null}
                          </div>
                          <Button
                            variant="ghost"
                            size="xs"
                            className="shrink-0 text-[var(--red)] hover:bg-[var(--red-tint)]"
                            onClick={() => removeRecipient(recipient)}
                          >
                            <Trash2 size={12} />
                            {t('vaultSecurity.removeRecipient')}
                          </Button>
                        </div>
                      ))
                    ) : (
                      <p className="px-3 py-4 text-center text-[11.5px] text-[var(--text-muted)]">
                        {t('vaultSecurity.noRecipients')}
                      </p>
                    )}
                  </div>

                  {recipientsError ? (
                    <div className="mt-2">
                      <FormError message={recipientsError} />
                    </div>
                  ) : null}

                  <div className="mt-3 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-3">
                    <p className="text-[11.5px] font-semibold text-[var(--text-secondary)]">
                      {t('vaultSecurity.addRecipient')}
                    </p>
                    <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <Field
                        label={t('vaultSecurity.recipientId')}
                        htmlFor="vault-recipient-id"
                      >
                        <input
                          id="vault-recipient-id"
                          value={recipientId}
                          onChange={event => {
                            setRecipientFormError(null)
                            setRecipientId(event.target.value)
                          }}
                          placeholder={t('vaultSecurity.recipientIdPlaceholder')}
                          className={inputClass}
                          spellCheck={false}
                        />
                      </Field>
                      <Field
                        label={t('vaultSecurity.publicKey')}
                        htmlFor="vault-recipient-key"
                      >
                        <textarea
                          id="vault-recipient-key"
                          value={publicKeyJson}
                          onChange={event => {
                            setRecipientFormError(null)
                            setPublicKeyJson(event.target.value)
                          }}
                          placeholder={t('vaultSecurity.publicKeyPlaceholder')}
                          rows={2}
                          className={cn(inputClass, 'mono h-auto py-2 text-[11.5px]')}
                          spellCheck={false}
                        />
                      </Field>
                    </div>
                    {recipientFormError ? (
                      <div className="mt-2">
                        <FormError message={recipientFormError} />
                      </div>
                    ) : null}
                    <div className="mt-3 flex flex-wrap items-end justify-between gap-3">
                      <div className="min-w-0 flex-1">
                        <label className="flex cursor-pointer items-center gap-2 text-[11.5px] font-medium text-[var(--text-secondary)]">
                          <input
                            type="checkbox"
                            checked={rotateVmk}
                            onChange={event => setRotateVmk(event.target.checked)}
                            className="h-3.5 w-3.5 accent-[var(--accent)]"
                          />
                          {t('vaultSecurity.rotateKey')}
                        </label>
                        {rotateVmk ? (
                          <div className="mt-1.5 max-w-[260px]">
                            <input
                              type="password"
                              value={rotatePassphrase}
                              onChange={event => setRotatePassphrase(event.target.value)}
                              placeholder={t('vaultSecurity.passphrase')}
                              autoComplete="current-password"
                              className={inputClass}
                            />
                            <p className="mt-1 text-[10.5px] text-[var(--text-muted)]">
                              {t('vaultSecurity.rotateKeyHint')}
                            </p>
                          </div>
                        ) : null}
                      </div>
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={recipientSubmitting}
                        onClick={() => void addRecipient()}
                      >
                        {recipientSubmitting ? (
                          <Loader2 size={13} className="animate-spin" />
                        ) : (
                          <UserPlus size={13} />
                        )}
                        {t('vaultSecurity.addRecipientAction')}
                      </Button>
                    </div>
                  </div>
                </Card>
              </>
            ) : null}

            {section === 'updates' ? (
              <>
                <Card>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <h3 className="flex items-center gap-1.5 text-[13px] font-semibold">
                        <Download size={14} className="text-[var(--accent)]" />
                        Pylora {appVersionLabel}
                      </h3>
                      <p className="mt-1 text-[11.5px] text-[var(--text-muted)]">
                        Install mode: <span className="font-medium">{installModeLabel}</span>
                      </p>
                      <p className="mt-1 flex flex-wrap items-center gap-1.5 text-[11.5px] text-[var(--text-muted)]">
                        <span>
                          Installation:{' '}
                          <span className="font-medium text-[var(--text-primary)]">
                            {effectiveInstallInfo?.label ?? 'Detecting…'}
                          </span>
                        </span>
                        {effectiveInstallInfo?.packageName ? (
                          <span className="mono rounded border border-[var(--border-color)] bg-[var(--bg-canvas)] px-1.5 py-0.5 text-[10.5px] text-[var(--text-secondary)]">
                            {effectiveInstallInfo.packageName}
                          </span>
                        ) : null}
                      </p>
                    </div>
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={checkingUpdates}
                      onClick={() => void checkForUpdates()}
                    >
                      {checkingUpdates ? (
                        <Loader2 size={13} className="animate-spin" />
                      ) : (
                        <RefreshCw size={13} />
                      )}
                      Check for Updates
                    </Button>
                  </div>

                  <div className="mt-3 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
                    {updateState ? (
                      updateState.status === 'available' && updateState.available ? (
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <Badge tone="accent">
                                Update v{updateState.available.version.replace(/^v/, '')} available
                              </Badge>
                              {updateState.available.coolingDown ? (
                                <Badge tone="amber">Cooling down</Badge>
                              ) : null}
                              {updateState.available.skipped ? (
                                <Badge tone="amber">Skipped</Badge>
                              ) : null}
                            </div>
                            <p className="mt-1 text-[11.5px] leading-snug text-[var(--text-muted)]">
                              {updateState.message}
                            </p>
                            {updateState.available.coolingDown && updateState.available.eligibleAt !== null ? (
                              <p className="mt-1 text-[11px] leading-snug text-[var(--amber)]">
                                Eligible to prompt on {formatTimestamp(updateState.available.eligibleAt)} after the supply-chain soak period.
                              </p>
                            ) : null}
                          </div>
                          <Button
                            variant="primary"
                            size="xs"
                            className="shrink-0"
                            onClick={openUpdateModal}
                          >
                            View Changelog &amp; Install
                          </Button>
                        </div>
                      ) : updateState.status === 'up-to-date' ? (
                        <div>
                          <Badge tone="green">Up to date</Badge>
                          <p className="mt-1 text-[11.5px] leading-snug text-[var(--text-muted)]">
                            {updateState.message}
                          </p>
                        </div>
                      ) : updateState.status === 'unconfigured' ? (
                        <div>
                          <Badge tone="amber">Signing keys not configured</Badge>
                          <p className="mt-1 text-[11.5px] leading-snug text-[var(--text-muted)]">
                            {updateState.message}
                          </p>
                        </div>
                      ) : (
                        <div>
                          <Badge tone="red">Update check failed</Badge>
                          <div className="mt-1.5">
                            <FormError message={updateState.message} />
                          </div>
                        </div>
                      )
                    ) : (
                      <p className="text-[11.5px] leading-snug text-[var(--text-muted)]">
                        Check the {settings.updateChannel === 'prerelease' ? 'pre-release' : 'stable'} channel for a cryptographically verified release.
                      </p>
                    )}
                  </div>

                  {effectiveInstallInfo?.installMode === 'package-manager' ? (
                    <div className="mt-3 space-y-2.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2.5">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="min-w-0">
                          <p className="text-[11px] font-medium text-[var(--text-muted)]">
                            Package manager upgrade
                          </p>
                          <p className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[12px] text-[var(--text-secondary)]">
                            <span>{effectiveInstallInfo.label}</span>
                            {effectiveInstallInfo.packageName ? (
                              <span className="mono rounded border border-[var(--border-color)] bg-[var(--bg-panel)] px-1.5 py-0.5 text-[10.5px]">
                                {effectiveInstallInfo.packageName}
                              </span>
                            ) : null}
                          </p>
                        </div>
                        {effectiveInstallInfo.canRunUpgrade ? (
                          <Button
                            variant="primary"
                            size="xs"
                            disabled={upgradingPackageManager}
                            onClick={() => void runPackageManagerUpgrade()}
                          >
                            {upgradingPackageManager ? (
                              <Loader2 size={12} className="animate-spin" />
                            ) : (
                              <RefreshCw size={12} />
                            )}
                            {upgradingPackageManager
                              ? 'Upgrading…'
                              : `Upgrade via ${effectiveInstallInfo.label}`}
                          </Button>
                        ) : null}
                      </div>
                      {effectiveInstallInfo.upgradeCommand ? (
                        <div>
                          <p className="text-[11px] font-medium text-[var(--text-muted)]">
                            Commands to run in your terminal
                          </p>
                          <div className="mt-1 flex items-start gap-2">
                            <pre className="mono min-w-0 flex-1 select-all whitespace-pre-wrap break-all rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-2.5 py-2 text-[11px] leading-relaxed text-[var(--text-secondary)]">
                              {effectiveInstallInfo.upgradeCommand}
                            </pre>
                            <Button
                              variant="secondary"
                              size="xs"
                              onClick={() =>
                                copyUpgradeCommand(effectiveInstallInfo.upgradeCommand ?? '')
                              }
                            >
                              {copiedUpgradeCommand ? (
                                <Check size={12} />
                              ) : (
                                <ClipboardCopy size={12} />
                              )}
                              {copiedUpgradeCommand ? 'Copied' : 'Copy'}
                            </Button>
                          </div>
                        </div>
                      ) : null}
                      {effectiveInstallInfo.upgradeNote ? (
                        <p className="text-[11px] leading-snug text-[var(--text-muted)]">
                          {effectiveInstallInfo.upgradeNote}
                        </p>
                      ) : null}
                      {packageManagerUpgradeResult ? (
                        <div className="space-y-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge tone={packageManagerUpgradeResult.success ? 'green' : 'red'}>
                              {packageManagerUpgradeResult.success
                                ? 'Upgrade succeeded'
                                : 'Upgrade failed'}
                              {packageManagerUpgradeResult.exitCode !== null
                                ? ` · exit ${packageManagerUpgradeResult.exitCode}`
                                : ''}
                            </Badge>
                            <span className="text-[11.5px] text-[var(--text-secondary)]">
                              {packageManagerUpgradeResult.message}
                            </span>
                          </div>
                          {packageManagerUpgradeResult.stdout ||
                          packageManagerUpgradeResult.stderr ? (
                            <pre className="mono max-h-[180px] overflow-auto rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] p-2.5 text-[11px] leading-relaxed text-[var(--text-secondary)]">
                              {[packageManagerUpgradeResult.stdout, packageManagerUpgradeResult.stderr]
                                .filter(part => part.length > 0)
                                .join('\n')}
                            </pre>
                          ) : null}
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </Card>

                {externalUpdate?.updatedOnDisk || packageManagerUpgradeResult?.success ? (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--green-border)] bg-[var(--green-tint)] px-4 py-3">
                    <p className="text-[12px] font-medium text-[var(--tone-green-fg)]">
                      New version installed on disk
                      {externalUpdate?.detectedVersion
                        ? ` (v${externalUpdate.detectedVersion.replace(/^v/, '')})`
                        : ''}{' '}
                      — restart Pylora to apply.
                    </p>
                    <Button
                      variant="primary"
                      size="xs"
                      className="shrink-0"
                      onClick={() => void restartApp()}
                    >
                      Restart Now
                    </Button>
                  </div>
                ) : null}

                <Card>
                  <SettingRow
                    title="Check for updates automatically"
                    description="Run a silent verified release check once at startup. Updates are never installed without confirmation."
                  >
                    <Switch
                      checked={settings.autoCheckUpdates}
                      onCheckedChange={value => patchSettings({ autoCheckUpdates: value })}
                      label="Check for updates automatically"
                    />
                  </SettingRow>
                  <SettingRow
                    title="Notify on update check failure"
                    description="Record a notification when an automatic update check fails, at most once every 24 hours."
                  >
                    <Switch
                      checked={settings.notifyUpdateFailures}
                      onCheckedChange={value => patchSettings({ notifyUpdateFailures: value })}
                      label="Notify on update check failure"
                    />
                  </SettingRow>
                  <SettingRow
                    title="Supply-chain update delay"
                    description="Wait before prompting to install new releases so compromised builds can be yanked during the soak period."
                  >
                    <Select
                      value={String(settings.updateDelayHours)}
                      onValueChange={value => patchSettings({ updateDelayHours: Number(value) })}
                      ariaLabel="Supply-chain update delay"
                      className="w-[180px]"
                      options={[
                        { value: '0', label: 'Off (immediate)' },
                        { value: '24', label: '24 hours (Recommended)' },
                        { value: '72', label: '3 days' },
                        { value: '168', label: '7 days' },
                      ]}
                    />
                  </SettingRow>
                  <SettingRow
                    title="Update channel"
                    description="Stable follows production releases; Pre-release includes release candidates."
                  >
                    <Select
                      value={settings.updateChannel}
                      onValueChange={value =>
                        patchSettings({ updateChannel: value as UpdateChannelId })
                      }
                      ariaLabel="Update channel"
                      className="w-[150px]"
                      options={[
                        { value: 'stable', label: 'Stable' },
                        { value: 'prerelease', label: 'Pre-release' },
                      ]}
                    />
                  </SettingRow>
                  {skippedVersionLabel ? (
                    <SettingRow
                      title={`Skipped version ${skippedVersionLabel}`}
                      description="Skipped releases stay hidden in the header until you clear this, but remain installable from this page."
                    >
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={() => {
                          void run(api.skipUpdateVersion(null))
                        }}
                      >
                        Clear skipped version ({skippedVersionLabel})
                      </Button>
                    </SettingRow>
                  ) : null}
                </Card>
              </>
            ) : null}

            {section === 'providers' ? (
              <>
                <Card>
                  <Field
                    label="Password manager backend"
                    htmlFor="settings-password-manager"
                    hint="Auto prefers a connected password manager, then the OS keychain."
                  >
                    <Select
                      id="settings-password-manager"
                      value={settings.passwordManager}
                      onValueChange={value => patchSettings({ passwordManager: value })}
                      options={settings.passwordManagers.map(choice => ({
                        value: choice.id,
                        label: choice.label,
                      }))}
                    />
                  </Field>
                </Card>

                <Card>
                  <h3 className="text-[13px] font-semibold">Auto-Lock After Inactivity</h3>
                  <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                    Lock encrypted vaults automatically after this much idle time. The countdown
                    shows in the header lock pill while unlocked.
                  </p>
                  <div className="mt-3 flex items-center gap-0.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-0.5">
                    {AUTO_LOCK_OPTIONS.map(option => (
                      <button
                        key={option.mins}
                        type="button"
                        onClick={() => patchSettings({ autoLockMins: option.mins })}
                        className={cn(
                          'focus-ring h-8 flex-1 rounded px-2 text-[11.5px] font-medium transition-colors',
                          settings.autoLockMins === option.mins
                            ? 'bg-[var(--bg-surface)] text-[var(--text-primary)]'
                            : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
                        )}
                      >
                        {option.label}
                      </button>
                    ))}
                  </div>
                </Card>

                <Card>
                  <div className="flex items-center justify-between">
                    <div>
                      <h3 className="text-[13px] font-semibold">Provider status</h3>
                      <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                        {snapshot.providers.passwordManagerLabel}
                      </p>
                    </div>
                    <Button
                      variant="secondary"
                      size="xs"
                      onClick={() => {
                        void run(api.probeProviders())
                      }}
                    >
                      <RefreshCw size={12} />
                      Refresh
                    </Button>
                  </div>
                  <div className="mt-3 overflow-hidden rounded-md border border-[var(--border-color)]">
                    {snapshot.providers.items.map(provider => (
                      <div
                        key={provider.id}
                        className="flex items-center gap-2.5 border-b border-[var(--border-color)]/60 px-3 py-2 last:border-b-0"
                      >
                        <span
                          className={cn('h-2 w-2 shrink-0 rounded-full', toneDotClass(provider.tone))}
                        />
                        <span className="min-w-0 flex-1 truncate text-[12px] font-medium">
                          {provider.name}
                        </span>
                        <span
                          className={cn('text-[11px]', toneClass(provider.tone))}
                          title={provider.detail || provider.label}
                        >
                          {provider.label}
                        </span>
                        {provider.label.trim().toLowerCase() === 'locked' &&
                        (provider.id === 'op' || provider.id === 'bw') ? (
                          <Button
                            variant="secondary"
                            size="xs"
                            className="h-6 shrink-0 px-2 text-[11px]"
                            title={
                              provider.id === 'op'
                                ? 'Sign in with the 1Password desktop app'
                                : `Open ${provider.name} unlock in your terminal`
                            }
                            disabled={unlockingScheme !== null}
                            onClick={() => void unlockProvider(provider.id, provider.name)}
                          >
                            {unlockingScheme === provider.id && provider.id === 'op' ? (
                              <>
                                <Loader2 size={11} className="animate-spin" />
                                Signing in…
                              </>
                            ) : (
                              <>
                                <Unlock size={11} />
                                Unlock
                              </>
                            )}
                          </Button>
                        ) : null}
                        <span className="mono w-[104px] truncate text-right text-[10.5px] text-[var(--text-muted)]">
                          {provider.scheme}
                        </span>
                      </div>
                    ))}
                  </div>
                </Card>

                <Card>
                  <h3 className="flex items-center gap-1.5 text-[13px] font-semibold">
                    <ShieldCheck size={14} className="text-[var(--green)]" />
                    Zero plaintext secrets
                  </h3>
                  <p className="mt-1 text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                    Vault files store only references such as <span className="mono">op://</span>,{' '}
                    <span className="mono">keychain://</span> and{' '}
                    <span className="mono">ssh-agent://</span>. Pylora never implements its own
                    password database, never puts secrets on the command line, and clears resolved
                    values from memory after handoff.
                  </p>
                </Card>
              </>
            ) : null}

            {section === 'ai-terminal' ? (
              aiLoading && !aiBundle ? (
                <Card>
                  <p className="text-[12px] text-[var(--text-muted)]">Loading AI Terminal settings…</p>
                </Card>
              ) : aiBundle ? (
                <>
                  <FormError message={aiError} />

                  <Card>
                    <div className="mb-3 flex items-center justify-between gap-2">
                      <div>
                        <h3 className="text-[13px] font-semibold">AI CLI Provider</h3>
                        <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                          Pylora runs your chosen AI CLI in isolated non-interactive prompt mode
                          (tools/MCP disabled where supported) — all terminal execution stays inside
                          Pylora’s guarded PTY.
                        </p>
                      </div>
                      <Badge tone="accent" className="shrink-0 whitespace-nowrap">
                        {aiBundle.providers.filter(p => p.installed).length} detected
                      </Badge>
                    </div>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      {aiBundle.providers.map(provider => {
                        const selected = aiBundle.settings.provider === provider.id
                        return (
                          <button
                            key={provider.id}
                            type="button"
                            onClick={() =>
                              persistAiSettings({
                                ...aiBundle.settings,
                                provider: provider.id as AiProviderId,
                              })
                            }
                            className={cn(
                              'rounded-lg border p-3 text-left transition-colors',
                              selected
                                ? 'border-[var(--accent-border)] bg-[var(--accent-tint)]'
                                : 'border-[var(--border-color)] bg-[var(--bg-canvas)] hover:border-[var(--accent-border)]',
                            )}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-[12.5px] font-semibold">{provider.label}</span>
                              <Badge tone={provider.installed ? 'green' : 'neutral'}>
                                {provider.installed ? 'Installed' : 'Not found'}
                              </Badge>
                            </div>
                            <p className="mt-1 text-[11px] leading-snug text-[var(--text-muted)]">
                              {provider.hint}
                            </p>
                            {provider.resolvedPath ? (
                              <p className="mono mt-1.5 truncate text-[10px] text-[var(--text-secondary)]">
                                {provider.resolvedPath}
                              </p>
                            ) : null}
                          </button>
                        )
                      })}
                    </div>

                    <div className="mt-4 grid grid-cols-1 gap-3 border-t border-[var(--border-color)]/60 pt-3 sm:grid-cols-3">
                      <Field
                        label="Model override (optional)"
                        htmlFor="ai-terminal-model"
                        hint="Leave blank for CLI default. Required for Ollama."
                      >
                        <input
                          id="ai-terminal-model"
                          defaultValue={aiBundle.settings.model ?? ''}
                          key={`model-${aiBundle.settings.provider}-${aiBundle.settings.model ?? ''}`}
                          onBlur={event => {
                            const value = event.target.value.trim() || null
                            if (value !== aiBundle.settings.model) {
                              persistAiSettings({ ...aiBundle.settings, model: value })
                            }
                          }}
                          placeholder="e.g. qwen2.5-coder:7b"
                          className={cn(inputClass, 'mono text-[12px]')}
                          spellCheck={false}
                        />
                      </Field>
                      <Field
                        label="Thinking effort (pi.dev)"
                        htmlFor="ai-terminal-thinking"
                        hint="Optional: minimal, low, medium, high."
                      >
                        <Select
                          id="ai-terminal-thinking"
                          value={aiBundle.settings.thinking ?? ''}
                          onValueChange={value =>
                            persistAiSettings({
                              ...aiBundle.settings,
                              thinking: value || null,
                            })
                          }
                          options={[
                            { value: '', label: 'Provider default' },
                            { value: 'minimal', label: 'Minimal' },
                            { value: 'low', label: 'Low' },
                            { value: 'medium', label: 'Medium' },
                            { value: 'high', label: 'High' },
                          ]}
                        />
                      </Field>
                      <Field
                        label="Custom binary path (optional)"
                        htmlFor="ai-terminal-binary"
                        hint="Override executable path for the selected CLI."
                      >
                        <input
                          id="ai-terminal-binary"
                          defaultValue={aiBundle.settings.binaryOverride ?? ''}
                          key={`bin-${aiBundle.settings.provider}-${aiBundle.settings.binaryOverride ?? ''}`}
                          onBlur={event => {
                            const value = event.target.value.trim() || null
                            if (value !== aiBundle.settings.binaryOverride) {
                              persistAiSettings({ ...aiBundle.settings, binaryOverride: value })
                            }
                          }}
                          placeholder="Auto-detect in PATH"
                          className={cn(inputClass, 'mono text-[12px]')}
                          spellCheck={false}
                        />
                      </Field>
                    </div>
                  </Card>

                  <Card>
                    <div className="mb-2 flex items-center justify-between gap-2">
                      <div>
                        <h3 className="text-[13px] font-semibold">Default Risk &amp; Approval Policy</h3>
                        <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                          Applies to local shells and SSH connections without a per-host override.
                          Uses your existing MCP read-only allowlists, config-mode prompt guard, and
                          custom deny list.
                        </p>
                      </div>
                      <Button
                        variant="secondary"
                        size="xs"
                        className="shrink-0 whitespace-nowrap"
                        onClick={() => onSectionChange('mcp')}
                      >
                        Edit Guardrails
                      </Button>
                    </div>

                    <SettingRow
                      title="Default command approval policy"
                      description="Auto Read-Only (Strict) explores read-only state automatically and pauses for approval on anything mutating."
                    >
                      <div className="w-56">
                        <Select
                          id="ai-terminal-policy"
                          ariaLabel="Default command approval policy"
                          value={aiBundle.settings.defaultPolicy}
                          onValueChange={value =>
                            persistAiSettings({
                              ...aiBundle.settings,
                              defaultPolicy: value as AiExecutionPolicyId,
                            })
                          }
                          options={[
                            { value: 'auto-read-only-strict', label: 'Auto Read-Only (Strict)' },
                            { value: 'auto-read-only-general', label: 'Auto Read-Only (General)' },
                            { value: 'suggest-only', label: 'Suggest Only (Never Auto-Run)' },
                            { value: 'auto-approve', label: 'Auto-Approve (High Risk)' },
                          ]}
                        />
                      </div>
                    </SettingRow>

                    <SettingRow
                      title="Maximum automatic read-only steps"
                      description="Caps consecutive read-only exploration commands per prompt before requiring operator input."
                    >
                      <div className="w-28">
                        <Select
                          id="ai-terminal-max-steps"
                          ariaLabel="Maximum automatic read-only steps"
                          value={String(aiBundle.settings.maxAutoSteps)}
                          onValueChange={value =>
                            persistAiSettings({
                              ...aiBundle.settings,
                              maxAutoSteps: Number.parseInt(value, 10),
                            })
                          }
                          options={[
                            { value: '1', label: '1 step' },
                            { value: '3', label: '3 steps' },
                            { value: '5', label: '5 steps' },
                            { value: '8', label: '8 steps' },
                            { value: '12', label: '12 steps' },
                          ]}
                        />
                      </div>
                    </SettingRow>

                    <SettingRow
                      title="Include terminal output in prompts by default"
                      description="Recent clean terminal lines are scrubbed through Pylora’s secret redactor before leaving this machine."
                    >
                      <Switch
                        checked={aiBundle.settings.includeTerminalContextByDefault}
                        onCheckedChange={checked =>
                          persistAiSettings({
                            ...aiBundle.settings,
                            includeTerminalContextByDefault: checked,
                          })
                        }
                        label="Include terminal context by default"
                      />
                    </SettingRow>
                  </Card>

                  <Card>
                    <h3 className="text-[13px] font-semibold">Per-Host Overrides</h3>
                    <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                      Saved locally in <span className="mono">ai-terminal-settings.json</span>{' '}
                      (<span className="mono">0600</span>, outside Git). Click “Save for host”
                      inside any SSH tab in the AI Terminal to add or update a host override.
                    </p>
                    {Object.keys(aiBundle.settings.perHostOverrides).length === 0 ? (
                      <p className="mt-3 text-[11.5px] text-[var(--text-muted)]">
                        No per-host overrides configured yet.
                      </p>
                    ) : (
                      <div className="mt-3 space-y-1.5">
                        {Object.entries(aiBundle.settings.perHostOverrides).map(([hostId, ov]) => {
                          const conn = snapshot.connections.find(c => c.id === hostId)
                          return (
                            <div
                              key={hostId}
                              className="flex items-center justify-between gap-2 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 py-2 text-[12px]"
                            >
                              <div className="min-w-0">
                                <p className="truncate font-medium">
                                  {conn ? `${conn.name} (${conn.host})` : hostId}
                                </p>
                                <p className="text-[11px] text-[var(--text-muted)]">
                                  Policy: {ov.policy ?? 'Inherit global'} · Profile: {ov.deviceProfile}
                                </p>
                              </div>
                              <Button
                                variant="ghost"
                                size="xs"
                                onClick={() => {
                                  const nextOverrides = { ...aiBundle.settings.perHostOverrides }
                                  delete nextOverrides[hostId]
                                  persistAiSettings({
                                    ...aiBundle.settings,
                                    perHostOverrides: nextOverrides,
                                  })
                                }}
                              >
                                <Trash2 size={12} />
                                Remove
                              </Button>
                            </div>
                          )
                        })}
                      </div>
                    )}
                  </Card>
                </>
              ) : null
            ) : null}

            {section === 'mcp' ? (
              mcpLoading && !mcpSettings ? (
                <Card>
                  <p className="flex items-center gap-2 text-[12px] text-[var(--text-muted)]">
                    <Loader2 size={13} className="animate-spin text-[var(--accent)]" />
                    Loading MCP connector settings…
                  </p>
                </Card>
              ) : mcpSettings ? (
                <>
                  {mcpError ? <FormError message={mcpError} /> : null}
                  <Card>
                    <h3 className="flex items-center gap-1.5 text-[13px] font-semibold">
                      <SquareTerminal size={14} className="text-[var(--accent)]" />
                      Local MCP Connector
                    </h3>
                    <p className="mt-1 text-[11px] leading-snug text-[var(--text-muted)]">
                      Serves Pylora tools over local stdio JSON-RPC. Disabled by default; nothing
                      listens on a network socket.
                    </p>
                    <div className="mt-3 border-t border-[var(--border-color)]/60 pt-1">
                      <SettingRow
                        title="Enable Local MCP Connector"
                        description="Off by default. When disabled, pylora mcp exits unless --enable is passed."
                      >
                        <Switch
                          checked={mcpSettings.enabled}
                          onCheckedChange={value =>
                            persistMcp({ ...mcpSettings, enabled: value })
                          }
                          label="Enable Local MCP Connector"
                        />
                      </SettingRow>
                      <SettingRow
                        title="Allow Vault Writes"
                        description="Permit catalogue, folder, connection and Git commit tools (--allow-write)."
                      >
                        <Switch
                          checked={mcpSettings.allow_write}
                          onCheckedChange={value =>
                            persistMcp({ ...mcpSettings, allow_write: value })
                          }
                          label="Allow Vault Writes"
                        />
                      </SettingRow>
                      <SettingRow
                        title="Allow SSH Sessions"
                        description="Permit SSH probe, exec, interactive PTY sessions and terminal launch (--allow-ssh)."
                      >
                        <Switch
                          checked={mcpSettings.allow_ssh}
                          onCheckedChange={value =>
                            persistMcp({ ...mcpSettings, allow_ssh: value })
                          }
                          label="Allow SSH Sessions"
                        />
                      </SettingRow>
                    </div>
                    <div className="mt-3 border-t border-[var(--border-color)]/60 pt-3">
                      <Field
                        label="SSH Guard Mode"
                        htmlFor="mcp-ssh-mode"
                        hint="Network Read-Only is a strict allowlist for network devices. Read-Only is the general denylist. Full only applies custom deny patterns."
                      >
                        <Select
                          id="mcp-ssh-mode"
                          value={mcpSettings.ssh_mode}
                          onValueChange={value =>
                            persistMcp({
                              ...mcpSettings,
                              ssh_mode:
                                value === 'full'
                                  ? 'full'
                                  : value === 'read-only'
                                    ? 'read-only'
                                    : 'network-read-only',
                            })
                          }
                          options={[
                            {
                              value: 'network-read-only',
                              label: 'Network Read-Only (Strict Allowlist)',
                            },
                            { value: 'read-only', label: 'Read-Only (General Denylist)' },
                            { value: 'full', label: 'Full (custom deny patterns only)' },
                          ]}
                        />
                      </Field>
                    </div>
                  </Card>

                  <Card>
                    <h3 className="text-[13px] font-semibold">Filters → Network</h3>
                    <p className="mt-1 text-[11px] leading-snug text-[var(--text-muted)]">
                      Built-in filter rules ship inside Pylora and update automatically with app
                      releases and security fixes. Only your preset toggles, individual rule
                      overrides, and custom rules are stored in mcp-settings.json.
                    </p>

                    <div className="mt-3 border-t border-[var(--border-color)]/60 pt-1">
                      <SettingRow
                        title="Block Config-Mode Prompts (PTY Prompt Guard)"
                        description="While an interactive PTY shows a config-mode prompt (Cisco/Arista/FortiOS, JunOS, Huawei/H3C), only end, exit, or quit may be sent."
                      >
                        <Switch
                          checked={mcpSettings.network_filters.block_config_prompts}
                          onCheckedChange={value =>
                            updateNetworkFilters({ block_config_prompts: value })
                          }
                          label="Block Config-Mode Prompts"
                        />
                      </SettingRow>
                    </div>

                    {mcpBuiltinsError ? (
                      <div className="mt-3">
                        <FormError message={mcpBuiltinsError} />
                      </div>
                    ) : null}

                    <div className="mt-3 space-y-2">
                      {groupedBuiltinFilters.map(group => {
                        const presetEnabled =
                          mcpSettings.network_filters.enabled_presets.includes(group.preset)
                        const expanded = expandedPresets.has(group.preset)
                        const shortLabels: Record<string, string> = {
                          cisco_arista: 'Cisco / Arista',
                          huawei_h3c: 'Huawei / H3C',
                          juniper_junos: 'Juniper JunOS',
                          mikrotik_routeros: 'MikroTik',
                          fortios_panos: 'FortiOS / PAN-OS',
                          network_pipes: 'Safe Pipe Filters',
                        }
                        const label = shortLabels[group.preset] ?? group.vendorLabel
                        return (
                          <div
                            key={group.preset}
                            className="overflow-hidden rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)]"
                          >
                            <div className="flex items-center gap-2 px-3 py-2">
                              <input
                                type="checkbox"
                                checked={presetEnabled}
                                onChange={event =>
                                  togglePreset(group.preset, event.target.checked)
                                }
                                aria-label={`Enable ${label} preset`}
                                className="h-3.5 w-3.5 accent-[var(--accent)]"
                              />
                              <button
                                type="button"
                                onClick={() => togglePresetExpanded(group.preset)}
                                className="focus-ring flex min-w-0 flex-1 items-center gap-1.5 text-left"
                              >
                                {expanded ? (
                                  <ChevronDown size={13} className="shrink-0 text-[var(--text-muted)]" />
                                ) : (
                                  <ChevronRight size={13} className="shrink-0 text-[var(--text-muted)]" />
                                )}
                                <span className="min-w-0">
                                  <span className="block truncate text-[12px] font-medium">
                                    {label}
                                  </span>
                                  <span className="block truncate text-[10.5px] text-[var(--text-muted)]">
                                    {group.vendorLabel} · {group.rules.length} rules
                                  </span>
                                </span>
                              </button>
                              <Badge tone={presetEnabled ? 'green' : 'neutral'}>
                                {presetEnabled ? 'On' : 'Off'}
                              </Badge>
                            </div>
                            {expanded ? (
                              <div className="border-t border-[var(--border-color)]/60">
                                {group.rules.map(rule => {
                                  const ruleEnabled =
                                    !mcpSettings.network_filters.disabled_builtin_ids.includes(
                                      rule.id,
                                    )
                                  return (
                                    <label
                                      key={rule.id}
                                      className={cn(
                                        'flex cursor-pointer items-start gap-2.5 border-b border-[var(--border-color)]/40 px-3 py-1.5 last:border-b-0',
                                        !presetEnabled && 'opacity-55',
                                      )}
                                    >
                                      <input
                                        type="checkbox"
                                        checked={ruleEnabled}
                                        onChange={event =>
                                          toggleBuiltinRule(rule.id, event.target.checked)
                                        }
                                        aria-label={`Enable rule ${rule.id}`}
                                        className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-[var(--accent)]"
                                      />
                                      <span className="min-w-0 flex-1">
                                        <span className="mono block truncate text-[11px] text-[var(--text-primary)]">
                                          “{rule.pattern}”
                                        </span>
                                        <span className="block text-[10.5px] leading-snug text-[var(--text-muted)]">
                                          {rule.description}
                                        </span>
                                      </span>
                                      <span className="mono shrink-0 text-[9.5px] uppercase tracking-wide text-[var(--text-muted)]">
                                        {rule.kind.replace('-', ' ')}
                                      </span>
                                    </label>
                                  )
                                })}
                              </div>
                            ) : null}
                          </div>
                        )
                      })}
                    </div>

                    <div className="mt-4 space-y-3 border-t border-[var(--border-color)]/60 pt-3">
                      <TagInputField
                        title="Extra Allowed Commands"
                        description="Additional read-only command prefixes, exact names, or /regex/ patterns for Network Read-Only mode. Press Enter or Space to add."
                        values={mcpSettings.network_filters.extra_allow_commands}
                        placeholder="e.g. show environment all"
                        onChange={next =>
                          updateNetworkFilters({ extra_allow_commands: next })
                        }
                      />
                      <TagInputField
                        title="Extra Allowed Pipe Filters"
                        description="Additional safe pipe filters allowed after '|' in Network Read-Only mode."
                        values={mcpSettings.network_filters.extra_allow_pipes}
                        placeholder="e.g. grep"
                        onChange={next =>
                          updateNetworkFilters({ extra_allow_pipes: next })
                        }
                      />
                      <TagInputField
                        title="Extra Deny Patterns"
                        description="Always blocked in every mode, case-insensitive substring match."
                        values={mcpSettings.custom_deny_patterns}
                        placeholder="e.g. secret-host, factory-reset"
                        onChange={next =>
                          persistMcp({ ...mcpSettings, custom_deny_patterns: next })
                        }
                      />
                    </div>
                  </Card>

                  <Card>
                    <h3 className="text-[13px] font-semibold">Granular Allowlists</h3>
                    <p className="mt-1 text-[11px] leading-snug text-[var(--text-muted)]">
                      Empty allowlists allow every target (subject to policy). Otherwise connections
                      must match an allowed tag, folder, or connection UUID. Vault UUIDs restrict
                      which vault this connector may serve.
                    </p>
                    <div className="mt-3 space-y-4">
                      <AllowlistField
                        title="Allowed Vaults"
                        description="Search and select vaults or enter vault UUIDs. Leave empty to allow the active vault."
                        options={snapshot.vaults.map(vault => ({
                          value: vault.id,
                          label: vault.name,
                        }))}
                        values={mcpSettings.allowed_vaults}
                        placeholder="Search vaults or paste a UUID"
                        onChange={next =>
                          persistMcp({ ...mcpSettings, allowed_vaults: next })
                        }
                      />
                      <AllowlistField
                        title="Allowed Folders"
                        description="Pick folders or enter folder UUIDs/names. Applies to SSH and launch tools."
                        options={snapshot.folders.map(folder => ({
                          value: folder.id,
                          label: `${'· '.repeat(folder.depth)}${folder.name}`,
                        }))}
                        values={mcpSettings.allowed_folders}
                        placeholder="folder UUID or name"
                        onChange={next =>
                          persistMcp({ ...mcpSettings, allowed_folders: next })
                        }
                      />
                      <AllowlistField
                        title="Allowed Tags"
                        description="Pick tags or enter tag names. Connections carrying any allowed tag are in scope."
                        options={snapshot.tags.map(tag => ({
                          value: tag.name,
                          label: `${tag.name} (${tag.count})`,
                        }))}
                        values={mcpSettings.allowed_tags}
                        placeholder="tag name"
                        onChange={next =>
                          persistMcp({ ...mcpSettings, allowed_tags: next })
                        }
                      />
                      <AllowlistField
                        title="Allowed Connections"
                        description="Pick individual connections or enter connection UUIDs."
                        options={snapshot.connections.map(connection => ({
                          value: connection.id,
                          label: `${connection.name} — ${connection.host}`,
                        }))}
                        values={mcpSettings.allowed_connections}
                        placeholder="connection UUID"
                        onChange={next =>
                          persistMcp({ ...mcpSettings, allowed_connections: next })
                        }
                      />
                    </div>
                  </Card>

                  <Card>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <h3 className="text-[13px] font-semibold">MCP Client JSON Config</h3>
                        <p className="mt-0.5 text-[11px] text-[var(--text-muted)]">
                          Copyable snippet for Claude Desktop, Cursor, Paseo and other MCP clients.
                        </p>
                      </div>
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={() => {
                          if (navigator.clipboard) {
                            void navigator.clipboard
                              .writeText(mcpSnippet)
                              .then(() => notify('MCP client config copied', 'success'))
                              .catch(() => notify('Could not access the clipboard', 'error'))
                          } else {
                            notify('Clipboard API is unavailable', 'error')
                          }
                        }}
                      >
                        <ClipboardCopy size={12} />
                        Copy JSON
                      </Button>
                    </div>
                    <pre className={cn(inputClass, 'mono mt-3 h-auto overflow-x-auto p-3 text-[11px] leading-relaxed')}>
                      {mcpSnippet}
                    </pre>
                  </Card>
                </>
              ) : null
            ) : null}
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
