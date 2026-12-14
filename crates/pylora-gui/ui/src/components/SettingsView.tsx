import {
  Check,
  ChevronLeft,
  ExternalLink,
  FileTerminal,
  Folder,
  GitBranch,
  Lock,
  Palette,
  RefreshCw,
  ShieldCheck,
  SquareTerminal,
  Terminal,
  X,
} from 'lucide-react'
import { useEffect, useState, type ReactNode } from 'react'
import { api, hasGitRemote } from '@/lib/api'
import type { GitSyncModeId, SettingsPatchInput, ThemePresetDto } from '@/lib/types'
import { cn, toneClass, toneDotClass } from '@/lib/utils'
import { useWorkspace, type SettingsSectionId } from '@/lib/workspace'
import {
  Badge,
  Button,
  Field,
  IconButton,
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
  { id: 'logging', label: 'Logging', description: 'Lossless session transcripts', icon: FileTerminal },
  { id: 'git', label: 'Git Sync', description: 'How the vault syncs with its remote', icon: GitBranch },
  { id: 'providers', label: 'Secrets & Providers', description: 'Resolved at launch', icon: ShieldCheck },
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
    description: 'Raw PTY capture, clean VT100 transcripts and asciicast v2 artifacts.',
  },
  git: {
    title: 'Git Sync',
    description: 'Every vault edit is committed locally; choose when it reaches the remote.',
  },
  providers: {
    title: 'Secrets & Providers',
    description: 'Vault entries hold references only; values are resolved at launch time.',
  },
}

const GIT_SYNC_MODES: { id: GitSyncModeId; label: string }[] = [
  { id: 'instant', label: 'Instant (Auto pull & push on change)' },
  { id: 'manual', label: 'Manual' },
]

const GIT_AUTO_PULL_OPTIONS: { mins: number; label: string }[] = [
  { mins: 0, label: 'Off' },
  { mins: 1, label: '1 min' },
  { mins: 5, label: '5 min' },
  { mins: 15, label: '15 min' },
  { mins: 30, label: '30 min' },
]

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

export default function SettingsView({
  section,
  onSectionChange,
  onClose,
}: {
  section: SettingsSectionId
  onSectionChange: (section: SettingsSectionId) => void
  onClose: () => void
}) {
  const { snapshot, run, openTour, openVaultModal } = useWorkspace()
  const settings = snapshot.settings
  const hasRemote = hasGitRemote(snapshot)
  const [customBg, setCustomBg] = useState(settings.customBg ?? '')
  const [customText, setCustomText] = useState(settings.customText ?? '')
  const [filenameTemplate, setFilenameTemplate] = useState(settings.filenameTemplate)

  useEffect(() => {
    setCustomBg(settings.customBg ?? '')
    setCustomText(settings.customText ?? '')
  }, [settings.customBg, settings.customText])

  useEffect(() => {
    setFilenameTemplate(settings.filenameTemplate)
  }, [settings.filenameTemplate])

  const patchSettings = (patch: SettingsPatchInput) => {
    void run(api.updateSettings(patch))
  }

  return (
    <section className="flex min-w-0 flex-1 flex-col bg-[var(--bg-canvas)]">
      <div className="flex h-12 shrink-0 items-center justify-between border-b border-[var(--border-color)] px-5">
        <div className="flex min-w-0 items-center gap-3">
          <Button variant="ghost" size="xs" onClick={onClose}>
            <ChevronLeft size={14} />
            Back
          </Button>
          <span className="h-4 w-px shrink-0 bg-[var(--border-color)]" />
          <h1 className="truncate text-[13px] font-semibold tracking-tight">Settings</h1>
        </div>
        <IconButton size="xs" label="Close settings" onClick={onClose}>
          <X size={15} />
        </IconButton>
      </div>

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
                  <h3 className="text-[13px] font-semibold">Handoff model</h3>
                  <p className="mt-1 text-[11.5px] leading-relaxed text-[var(--text-muted)]">
                    Pylora never embeds a terminal emulator. It builds an argument-only launch spec
                    and hands it to the selected terminal, so your own profile, theme and clipboard
                    integrations stay intact. RDP goes to FreeRDP and VNC to TigerVNC.
                  </p>
                </Card>
              </>
            ) : null}

            {section === 'logging' ? (
              <>
                <Card className="p-4">
                  <h3 className="mb-1 text-[13px] font-semibold">Artifacts</h3>
                  <SettingRow
                    title="Session logging"
                    description="Wrap launched sessions in the pylora record PTY shim."
                  >
                    <Switch
                      checked={settings.defaultLogging}
                      onCheckedChange={value => patchSettings({ defaultLogging: value })}
                      label="Default session logging"
                    />
                  </SettingRow>
                  <SettingRow
                    title="Asciicast capture (.cast)"
                    description="Write a lossless asciicast v2 recording alongside log and raw."
                  >
                    <Switch
                      checked={settings.recordCast}
                      onCheckedChange={value => patchSettings({ recordCast: value })}
                      label="Asciicast capture"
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
                    <Badge tone="green">0600 · outside Git vaults</Badge>
                    <Badge>{settings.logLayout === 'flat' ? 'Flat layout' : 'YYYY/MM layout'}</Badge>
                  </div>
                </Card>
              </>
            ) : null}

            {section === 'git' ? (
              <>
                <Card>
                  <h3 className="text-[13px] font-semibold">Sync mode</h3>
                  <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                    Every vault edit is committed locally. Instant mode also pulls and pushes it
                    right away; manual mode only syncs when you press Sync.
                  </p>
                  <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {GIT_SYNC_MODES.map(mode => {
                      const selected = settings.gitSyncMode === mode.id
                      return (
                        <button
                          key={mode.id}
                          type="button"
                          onClick={() => patchSettings({ gitSyncMode: mode.id })}
                          className={cn(
                            'focus-ring flex items-center gap-2.5 rounded-md border px-3 py-2.5 text-left transition-colors',
                            selected
                              ? 'border-[var(--accent-border)] bg-[var(--accent-tint)]'
                              : 'border-[var(--border-color)] bg-[var(--bg-canvas)] hover:border-[var(--accent-border)]',
                          )}
                        >
                          <GitBranch
                            size={14}
                            className={
                              selected ? 'text-[var(--accent)]' : 'text-[var(--text-muted)]'
                            }
                          />
                          <span className="min-w-0 flex-1 text-[12px] font-medium">
                            {mode.label}
                          </span>
                          {selected ? (
                            <Check size={14} className="shrink-0 text-[var(--accent)]" />
                          ) : null}
                        </button>
                      )
                    })}
                  </div>
                </Card>

                <Card>
                  <h3 className="text-[13px] font-semibold">Auto-pull interval</h3>
                  <p className="mt-1 text-[11px] text-[var(--text-muted)]">
                    Quietly fast-forwards from the remote in the background, so teammates' commits
                    show up without asking.
                  </p>
                  <div className="mt-3 flex items-center gap-0.5 rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] p-0.5">
                    {GIT_AUTO_PULL_OPTIONS.map(option => (
                      <button
                        key={option.mins}
                        type="button"
                        onClick={() => patchSettings({ gitAutoPullMins: option.mins })}
                        className={cn(
                          'focus-ring h-8 flex-1 rounded px-2 text-[11.5px] font-medium transition-colors',
                          settings.gitAutoPullMins === option.mins
                            ? 'bg-[var(--bg-surface)] text-[var(--text-primary)]'
                            : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]',
                        )}
                      >
                        {option.label}
                      </button>
                    ))}
                  </div>
                  <p className="mono mt-3 break-all text-[10.5px] text-[var(--text-muted)]">
                    {snapshot.activeVault.gitRemote}
                  </p>
                  <div className="mt-2 flex items-center gap-2">
                    <Badge tone={hasRemote ? 'green' : 'amber'}>
                      {hasRemote ? 'Remote configured' : 'No remote configured'}
                    </Badge>
                    <Button
                      variant="secondary"
                      size="xs"
                      className="ml-auto"
                      disabled={!hasRemote}
                      onClick={() => {
                        void run(api.gitSyncNow())
                      }}
                    >
                      <RefreshCw size={12} />
                      Sync now
                    </Button>
                  </div>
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
                        <span className={cn('text-[11px]', toneClass(provider.tone))}>
                          {provider.label}
                        </span>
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
                    Vault entities store only references such as <span className="mono">op://</span>,{' '}
                    <span className="mono">keychain://</span> and{' '}
                    <span className="mono">ssh-agent://</span>. Pylora never implements its own
                    password database, never puts secrets in argv, and zeroizes resolved values after
                    the client handoff.
                  </p>
                </Card>
              </>
            ) : null}
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
