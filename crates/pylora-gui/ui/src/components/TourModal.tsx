import { FileTerminal, KeyRound, Layers3, Radar, Sparkles, Terminal, Zap } from 'lucide-react'
import { api } from '@/lib/api'
import { cn } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { Button, Kbd, Modal } from '@/components/ui'

const STEP_ICONS = [Layers3, KeyRound, Radar, Terminal, FileTerminal]

export default function TourModal() {
  const { snapshot, run, openQuickConnect } = useWorkspace()
  const tour = snapshot.tour
  const step = tour.steps[tour.step] ?? tour.steps[0]
  const Icon = STEP_ICONS[Math.min(tour.step, STEP_ICONS.length - 1)]
  const isLast = tour.step >= tour.steps.length - 1
  const progress = tour.steps.length > 0 ? ((tour.step + 1) / tour.steps.length) * 100 : 0

  return (
    <Modal
      open={tour.open}
      onOpenChange={open => {
        if (!open) void run(api.tourAction('dismiss'))
      }}
      title="Welcome to Pylora"
      description={`${tour.step + 1} of ${tour.steps.length} — Git-backed, secure connection management`}
      icon={<Sparkles size={16} />}
      size="md"
      footer={
        <>
          <Button
            variant="ghost"
            size="sm"
            className="mr-auto"
            onClick={() => {
              void run(api.tourAction('dismiss'))
            }}
          >
            Skip tour
          </Button>
          <Button
            variant="secondary"
            size="sm"
            disabled={tour.step === 0}
            onClick={() => {
              void run(api.tourAction('prev'))
            }}
          >
            Back
          </Button>
          {isLast ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                void (async () => {
                  const next = await run(api.tourAction('dismiss'))
                  if (next) openQuickConnect()
                })()
              }}
            >
              <Zap size={13} className="text-[var(--accent)]" />
              Quick Connect
            </Button>
          ) : null}
          <Button
            variant="primary"
            size="sm"
            onClick={() => {
              void run(api.tourAction(isLast ? 'dismiss' : 'next'))
            }}
          >
            {isLast ? 'Start exploring' : 'Next'}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="flex items-center gap-1.5">
          {tour.steps.map((row, index) => (
            <span
              key={row.title}
              className={cn(
                'h-1.5 flex-1 rounded-full transition-colors',
                index <= tour.step ? 'bg-[var(--accent)]' : 'bg-[var(--bg-surface)]',
              )}
            />
          ))}
        </div>

        <div className="rounded-lg border border-[var(--border-color)] bg-[var(--bg-canvas)] p-4">
          <div className="flex items-start gap-3">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-[var(--accent-tint)] text-[var(--accent)]">
              <Icon size={18} />
            </span>
            <div className="min-w-0">
              <h3 className="text-[14px] font-semibold tracking-tight">{step.title}</h3>
              <p className="mt-1.5 text-[12px] leading-relaxed text-[var(--text-muted)]">{step.body}</p>
            </div>
          </div>
        </div>

        <div className="flex items-center justify-between text-[10.5px] text-[var(--text-muted)]">
          <span className="flex items-center gap-1.5">
            <Kbd>Ctrl K</Kbd>
            command palette
          </span>
          <span>{Math.round(progress)}% complete</span>
        </div>
      </div>
    </Modal>
  )
}
