import { twMerge } from 'tailwind-merge'
import type { ToneId } from './types'

export type ClassValue =
  | string
  | number
  | boolean
  | null
  | undefined
  | ClassValue[]
  | Record<string, unknown>

function joinClasses(inputs: ClassValue[]): string {
  const parts: string[] = []
  for (const input of inputs) {
    if (!input) continue
    if (typeof input === 'string' || typeof input === 'number') {
      parts.push(String(input))
    } else if (Array.isArray(input)) {
      const nested = joinClasses(input)
      if (nested) parts.push(nested)
    } else if (typeof input === 'object') {
      for (const [key, value] of Object.entries(input)) {
        if (value) parts.push(key)
      }
    }
  }
  return parts.join(' ')
}

export function cn(...inputs: ClassValue[]): string {
  return twMerge(joinClasses(inputs))
}

/** Relative luminance of a `#rrggbb` colour (WCAG coefficients). */
export function luminance(hex: string): number {
  const digits = hex.replace('#', '')
  if (digits.length !== 6) return 0
  const channels = [0, 2, 4].map(offset => {
    const value = Number.parseInt(digits.slice(offset, offset + 2), 16) / 255
    return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]
}

export function isLightColor(hex: string): boolean {
  return luminance(hex) > 0.45
}

/** WCAG contrast ratio between two relative luminances (1:1 … 21:1). */
export function contrastRatio(l1: number, l2: number): number {
  const lighter = Math.max(l1, l2)
  const darker = Math.min(l1, l2)
  return (lighter + 0.05) / (darker + 0.05)
}

/**
 * Readable foreground for any filled surface.
 *
 * Both candidates are scored with the real WCAG contrast ratio, so accents that
 * sit in the mid-luminance band still get a legible label.
 */
export function contrastForeground(bgHex: string): string {
  const bgLum = luminance(bgHex)
  const darkLum = luminance('#0d1117')
  const lightLum = luminance('#ffffff')
  return contrastRatio(bgLum, darkLum) >= contrastRatio(bgLum, lightLum)
    ? '#0d1117'
    : '#ffffff'
}

/** Readable foreground for an accent-filled button. */
export function accentForeground(accent: string): string {
  return contrastForeground(accent)
}

/** Parse a `#rrggbb` string into 0-255 channels, or `null` when malformed. */
function parseHexChannels(hex: string): [number, number, number] | null {
  const digits = hex.replace('#', '')
  if (!/^[0-9a-f]{6}$/i.test(digits)) return null
  return [
    Number.parseInt(digits.slice(0, 2), 16),
    Number.parseInt(digits.slice(2, 4), 16),
    Number.parseInt(digits.slice(4, 6), 16),
  ]
}

function formatHexChannels([red, green, blue]: [number, number, number]): string {
  const channel = (value: number): string =>
    Math.round(Math.min(255, Math.max(0, value)))
      .toString(16)
      .padStart(2, '0')
  return `#${channel(red)}${channel(green)}${channel(blue)}`
}

/**
 * Harden a foreground colour until it clears a WCAG contrast threshold.
 *
 * `fgHex` is returned untouched when it already reaches `minRatio` against
 * `bgHex`; otherwise it is blended toward `targetHex` in 5% steps and the first
 * blend that clears the threshold is returned (the full target otherwise).
 */
export function ensureContrast(
  fgHex: string,
  bgHex: string,
  targetHex: string,
  minRatio = 5.2,
): string {
  const bgLuminance = luminance(bgHex)
  if (contrastRatio(luminance(fgHex), bgLuminance) >= minRatio) return fgHex
  const fg = parseHexChannels(fgHex)
  const target = parseHexChannels(targetHex)
  if (!fg || !target) return fgHex
  for (let percent = 5; percent <= 100; percent += 5) {
    const weight = percent / 100
    const blend = formatHexChannels([
      fg[0] + (target[0] - fg[0]) * weight,
      fg[1] + (target[1] - fg[1]) * weight,
      fg[2] + (target[2] - fg[2]) * weight,
    ])
    if (contrastRatio(luminance(blend), bgLuminance) >= minRatio) return blend
  }
  return formatHexChannels(target)
}

export function toneClass(tone: ToneId): string {
  switch (tone) {
    case 'success':
      return 'text-[var(--green)]'
    case 'warning':
      return 'text-[var(--amber)]'
    case 'error':
      return 'text-[var(--red)]'
    default:
      return 'text-[var(--text-muted)]'
  }
}

export function toneDotClass(tone: ToneId): string {
  switch (tone) {
    case 'success':
      return 'bg-[var(--green)]'
    case 'warning':
      return 'bg-[var(--amber)]'
    case 'error':
      return 'bg-[var(--red)]'
    default:
      return 'bg-[var(--text-muted)]'
  }
}

export function protocolTint(protocol: string): string {
  switch (protocol.toUpperCase()) {
    case 'SSH':
      return 'bg-[var(--accent-tint)] text-[var(--accent)] border-[var(--accent-border)]'
    case 'RDP':
      return 'bg-[var(--amber-tint)] text-[var(--amber)] border-[var(--amber-border)]'
    case 'VNC':
      return 'bg-[var(--green-tint)] text-[var(--green)] border-[var(--green-border)]'
    case 'SERIAL':
      return 'bg-[var(--accent-tint)] text-[var(--accent)] border-[var(--accent-border)]'
    default:
      return 'bg-[var(--hover)] text-[var(--text-muted)] border-[var(--border-color)]'
  }
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
}

export function formatDuration(ms: number | null): string {
  if (ms === null) return '—'
  const totalSeconds = Math.max(0, Math.round(ms / 1000))
  const hours = Math.floor(totalSeconds / 3600)
  const minutes = Math.floor((totalSeconds % 3600) / 60)
  const seconds = totalSeconds % 60
  if (hours > 0) return `${hours}h ${minutes}m`
  if (minutes > 0) return `${minutes}m ${seconds}s`
  return `${seconds}s`
}

export function formatTimestamp(unixSeconds: number | null): string {
  if (unixSeconds === null) return '—'
  return new Date(unixSeconds * 1000).toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function formatIsoTimestamp(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function formatNotificationTime(timestampMs: number, now: Date = new Date()): string {
  const date = new Date(timestampMs)
  if (Number.isNaN(date.getTime())) return ''
  const time = date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
  const sameDay = (a: Date, b: Date): boolean =>
    a.getFullYear() === b.getFullYear() &&
    a.getMonth() === b.getMonth() &&
    a.getDate() === b.getDate()
  if (sameDay(date, now)) return time
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1)
  if (sameDay(date, yesterday)) return `Yesterday, ${time}`
  if (date.getFullYear() === now.getFullYear()) {
    return date.toLocaleString(undefined, {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
    })
  }
  return date.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function formatNotificationFullTime(timestampMs: number): string {
  const date = new Date(timestampMs)
  if (Number.isNaN(date.getTime())) return ''
  return date.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

export function basename(path: string): string {
  return path.split(/[\\/]/).pop() ?? path
}

/** Fuzzy subsequence score; higher is better, -1 means no match. */
export function fuzzyScore(query: string, value: string): number {
  const needle = query.trim().toLowerCase()
  if (!needle) return 0
  const haystack = value.toLowerCase()
  const direct = haystack.indexOf(needle)
  if (direct >= 0) return 1000 - direct
  let score = 0
  let cursor = 0
  let streak = 0
  for (const char of needle) {
    const found = haystack.indexOf(char, cursor)
    if (found < 0) return -1
    streak = found === cursor ? streak + 1 : 0
    score += 10 + streak
    cursor = found + 1
  }
  return score
}
