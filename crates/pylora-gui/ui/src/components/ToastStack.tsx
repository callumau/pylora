import { CheckCircle2, Info, Loader2, TriangleAlert, X, XCircle } from 'lucide-react'
import { cn } from '@/lib/utils'

export type ToastTone = 'info' | 'success' | 'warning' | 'error'

export interface ToastItem {
  id: string
  tone: ToastTone
  message: string
  loading?: boolean
}

const TONE_CLASSES: Record<ToastTone, { card: string; pill: string; icon: string }> = {
  info: {
    card: 'border-[var(--accent-border)] bg-[var(--bg-panel)]',
    pill: 'bg-[var(--accent-tint)] text-[var(--tone-accent-fg)]',
    icon: 'text-[var(--tone-accent-fg)]',
  },
  success: {
    card: 'border-[var(--green-border)] bg-[var(--bg-panel)]',
    pill: 'bg-[var(--green-tint)] text-[var(--tone-green-fg)]',
    icon: 'text-[var(--tone-green-fg)]',
  },
  warning: {
    card: 'border-[var(--amber-border)] bg-[var(--bg-panel)]',
    pill: 'bg-[var(--amber-tint)] text-[var(--tone-amber-fg)]',
    icon: 'text-[var(--tone-amber-fg)]',
  },
  error: {
    card: 'border-[var(--red-border)] bg-[var(--bg-panel)]',
    pill: 'bg-[var(--red-tint)] text-[var(--tone-red-fg)]',
    icon: 'text-[var(--tone-red-fg)]',
  },
}

function ToastIcon({ toast }: { toast: ToastItem }) {
  const classes = TONE_CLASSES[toast.tone]
  if (toast.loading) {
    return <Loader2 size={15} className={cn('animate-spin', classes.icon)} />
  }
  switch (toast.tone) {
    case 'success':
      return <CheckCircle2 size={15} className={classes.icon} />
    case 'warning':
      return <TriangleAlert size={15} className={classes.icon} />
    case 'error':
      return <XCircle size={15} className={classes.icon} />
    case 'info':
    default:
      return <Info size={15} className={classes.icon} />
  }
}

export default function ToastStack({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[]
  onDismiss: (id: string) => void
}) {
  if (toasts.length === 0) return null
  return (
    <div className="fixed top-12 right-4 z-[90] flex w-[340px] max-w-[calc(100vw-2rem)] flex-col gap-2 pointer-events-none">
      {toasts.map(toast => {
        const classes = TONE_CLASSES[toast.tone]
        return (
          <div
            key={toast.id}
            role={toast.tone === 'error' ? 'alert' : 'status'}
            aria-live={toast.tone === 'error' ? undefined : 'polite'}
            className={cn(
              'animate-toast-in pointer-events-auto flex items-start gap-2.5 rounded-lg border px-3 py-2.5 shadow-[var(--shadow-panel)]',
              classes.card,
            )}
          >
            <span
              className={cn(
                'mt-px flex h-6 w-6 shrink-0 items-center justify-center rounded-full',
                classes.pill,
              )}
            >
              <ToastIcon toast={toast} />
            </span>
            <p className="min-w-0 flex-1 text-[12.5px] leading-snug text-[var(--text-primary)]">
              {toast.message}
            </p>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={() => onDismiss(toast.id)}
              className="focus-ring shrink-0 rounded p-0.5 text-[var(--text-muted)] transition-colors hover:text-[var(--text-primary)]"
            >
              <X size={13} />
            </button>
          </div>
        )
      })}
    </div>
  )
}
