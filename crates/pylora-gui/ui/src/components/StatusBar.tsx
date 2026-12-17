import { CheckCircle2, Circle, GitBranch, Loader2, TriangleAlert, XCircle } from 'lucide-react'
import type { NoticeDto } from '@/lib/types'
import { cn, toneClass } from '@/lib/utils'
import { useWorkspace } from '@/lib/workspace'
import { Kbd } from '@/components/ui'

function NoticeIcon({ tone }: { tone: NoticeDto['tone'] }) {
  if (tone === 'success') return <CheckCircle2 size={12} />
  if (tone === 'warning') return <TriangleAlert size={12} />
  if (tone === 'error') return <XCircle size={12} />
  return <Circle size={12} />
}

export default function StatusBar({
  notice,
  busy,
  onBack,
}: {
  notice: NoticeDto
  busy: boolean
  onBack?: () => void
}) {
  const { snapshot, openPalette } = useWorkspace()
  const vault = snapshot.activeVault

  return (
    <footer className="flex h-7 shrink-0 items-center gap-2.5 border-t border-[var(--border-color)] bg-[var(--bg-panel)] px-3 text-[11.5px] text-[var(--text-muted)]">
      <span className="flex shrink-0 items-center gap-1.5">
        <GitBranch size={11} />
        <span className="mono text-[var(--text-primary)]">{vault.name}</span>
        <span className="opacity-50">@</span>
        <span className="mono">{vault.branch}</span>
      </span>
      <span className="opacity-30">·</span>

      <div className={cn('flex min-w-0 flex-1 items-center gap-1.5', toneClass(notice.tone))}>
        {busy ? (
          <Loader2 size={11} className="shrink-0 animate-spin text-[var(--accent)]" />
        ) : (
          <span className="shrink-0">
            <NoticeIcon tone={notice.tone} />
          </span>
        )}
        <span className="truncate" title={notice.message}>
          {notice.message}
        </span>
      </div>

      <div className="hidden shrink-0 items-center gap-2 lg:flex">
        <button
          type="button"
          onClick={openPalette}
          className="flex items-center gap-1.5 rounded px-1 hover:text-[var(--text-primary)]"
        >
          <Kbd>Ctrl K</Kbd>
          Search
        </button>
        {onBack ? (
          <button
            type="button"
            onClick={onBack}
            className="flex items-center gap-1.5 rounded px-1 hover:text-[var(--text-primary)]"
          >
            <Kbd>Esc</Kbd>
            Back
          </button>
        ) : (
          <>
            <span className="flex items-center gap-1.5">
              <Kbd>j</Kbd>
              <Kbd>k</Kbd>
              Navigate
            </span>
            <span className="flex items-center gap-1.5">
              <Kbd>Enter</Kbd>
              Launch
            </span>
          </>
        )}
      </div>
    </footer>
  )
}
