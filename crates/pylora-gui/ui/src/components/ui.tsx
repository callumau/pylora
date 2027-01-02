import { Dialog, Select as SelectPrimitive, Tooltip as TooltipPrimitive } from '@/components/primitives'
import { AlertCircle, Check, ChevronDown, ChevronRight, X } from 'lucide-react'
import type { ButtonHTMLAttributes, ReactNode } from 'react'
import { cn } from '@/lib/utils'

export const menuContentClass =
  'z-[80] min-w-[200px] rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-1.5 shadow-[var(--shadow-panel)] outline-none'

export const menuItemClass =
  'flex h-8 cursor-pointer select-none items-center gap-2.5 rounded-sm px-2.5 text-[13px] text-[var(--text-primary)] outline-none data-[disabled]:pointer-events-none data-[disabled]:opacity-45 data-[highlighted]:bg-[var(--bg-hover)]'

export const menuDangerClass =
  'flex h-8 cursor-pointer select-none items-center gap-2.5 rounded-sm px-2.5 text-[13px] text-[var(--red)] outline-none data-[disabled]:pointer-events-none data-[disabled]:opacity-45 data-[highlighted]:bg-[var(--red-tint)]'

export const menuSeparatorClass = 'my-1 h-px bg-[var(--border-color)]'

export const menuLabelClass =
  'px-2.5 py-1 text-[11.5px] font-semibold uppercase tracking-wider text-[var(--text-secondary)]'

export const inputClass =
  'h-9 w-full rounded-md border border-[var(--border-color)] bg-[var(--bg-canvas)] px-3 text-[13px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] transition-colors focus-ring focus-visible:border-[var(--accent)] disabled:cursor-not-allowed disabled:opacity-60'

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'subtle'
type ButtonSize = 'md' | 'sm' | 'xs'

const buttonVariants: Record<ButtonVariant, string> = {
  primary:
    'border border-[color-mix(in_srgb,var(--accent-fg)_18%,transparent)] bg-[var(--accent)] text-[var(--accent-fg)] font-semibold shadow-sm hover:brightness-110 active:brightness-95',
  secondary:
    'border border-[var(--border-strong)] bg-[var(--surface-button)] text-[var(--text-primary)] hover:bg-[var(--bg-hover)] hover:border-[var(--accent-border)] active:bg-[var(--bg-active)]',
  ghost:
    'border border-transparent text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] active:text-[var(--text-primary)]',
  danger:
    'border border-transparent bg-[var(--red)] text-[var(--danger-fg)] font-semibold shadow-sm hover:brightness-110 active:brightness-95',
  subtle:
    'border border-transparent bg-[var(--bg-hover)] text-[var(--text-primary)] hover:bg-[var(--bg-active)]',
}

const buttonSizes: Record<ButtonSize, string> = {
  md: 'h-9 gap-2 px-3.5 text-[13px]',
  sm: 'h-8 gap-2 px-3 text-[12.5px]',
  xs: 'h-7 gap-1.5 px-2 text-[12px]',
}

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant
  size?: ButtonSize
}

export function Button({
  variant = 'secondary',
  size = 'md',
  className,
  type = 'button',
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        'inline-flex select-none items-center justify-center rounded-md font-medium transition-[background-color,color,filter,box-shadow] focus-ring disabled:pointer-events-none disabled:opacity-55',
        buttonVariants[variant],
        buttonSizes[size],
        className,
      )}
      {...props}
    />
  )
}

export interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant
  size?: 'sm' | 'xs'
  label: string
}

export function IconButton({
  variant = 'ghost',
  size = 'sm',
  label,
  className,
  type = 'button',
  children,
  ...props
}: IconButtonProps) {
  return (
    <button
      type={type}
      aria-label={label}
      title={label}
      className={cn(
        'inline-flex shrink-0 items-center justify-center rounded-md transition-colors focus-ring disabled:pointer-events-none disabled:opacity-55',
        size === 'sm' ? 'h-8 w-8' : 'h-7 w-7',
        buttonVariants[variant],
        className,
      )}
      {...props}
    >
      {children}
    </button>
  )
}

export function Kbd({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <kbd
      className={cn(
        'mono inline-flex h-[19px] items-center rounded border border-[var(--border-color)] bg-[var(--bg-canvas)] px-1.5 text-[11px] font-medium text-[var(--text-secondary)]',
        className,
      )}
    >
      {children}
    </kbd>
  )
}

export function Badge({
  children,
  className,
  tone = 'neutral',
}: {
  children: ReactNode
  className?: string
  tone?: 'neutral' | 'accent' | 'green' | 'amber' | 'red'
}) {
  const tones = {
    neutral: 'border-[var(--border-color)] bg-[var(--bg-hover)] text-[var(--text-muted)]',
    accent: 'border-[var(--accent-border)] bg-[var(--accent-tint)] text-[var(--tone-accent-fg)]',
    green: 'border-[var(--green-border)] bg-[var(--green-tint)] text-[var(--tone-green-fg)]',
    amber: 'border-[var(--amber-border)] bg-[var(--amber-tint)] text-[var(--tone-amber-fg)]',
    red: 'border-[var(--red-border)] bg-[var(--red-tint)] text-[var(--tone-red-fg)]',
  }
  return (
    <span
      className={cn(
        'inline-flex h-5 items-center gap-1 rounded border px-1.5 text-[11px] font-medium leading-none',
        tones[tone],
        className,
      )}
    >
      {children}
    </span>
  )
}

export function Field({
  label,
  hint,
  htmlFor,
  className,
  children,
}: {
  label: string
  hint?: ReactNode
  htmlFor?: string
  className?: string
  children: ReactNode
}) {
  return (
    <div className={cn('flex min-w-0 flex-col gap-1.5', className)}>
      <label htmlFor={htmlFor} className="text-xs font-medium text-[var(--text-muted)]">
        {label}
      </label>
      {children}
      {hint ? <p className="text-[11px] leading-snug text-[var(--text-muted)]">{hint}</p> : null}
    </div>
  )
}

/** Inline validation / backend failure banner for forms and dialogs. */
export function FormError({ message }: { message: string | null }) {
  if (!message) return null
  return (
    <div
      role="alert"
      className="flex items-start gap-2 rounded-md border border-[var(--red-border)] bg-[var(--red-tint)] px-3 py-2 text-[12px] text-[var(--tone-red-fg)]"
    >
      <AlertCircle size={14} className="mt-px shrink-0" />
      <span className="min-w-0 leading-snug">{message}</span>
    </div>
  )
}

export interface SelectOption {
  value: string
  label: string
  disabled?: boolean
}

export interface SelectProps {
  value: string
  onValueChange: (value: string) => void
  options: SelectOption[]
  placeholder?: string
  id?: string
  disabled?: boolean
  className?: string
  ariaLabel?: string
  title?: string
}

const NONE = '__none__'

export function Select({
  value,
  onValueChange,
  options,
  placeholder = 'Select…',
  id,
  disabled,
  className,
  ariaLabel,
  title,
}: SelectProps) {
  return (
    <SelectPrimitive.Root
      value={value === '' ? NONE : value}
      onValueChange={next => onValueChange(next === NONE ? '' : next)}
      disabled={disabled}
    >
      <SelectPrimitive.Trigger
        id={id}
        aria-label={ariaLabel}
        title={title}
        className={cn(
          inputClass,
          'flex cursor-pointer items-center justify-between gap-2 text-left data-[placeholder]:text-[var(--text-muted)]',
          className,
        )}
      >
        <SelectPrimitive.Value placeholder={placeholder} />
        <SelectPrimitive.Icon>
          <ChevronDown size={14} className="text-[var(--text-muted)]" />
        </SelectPrimitive.Icon>
      </SelectPrimitive.Trigger>
      <SelectPrimitive.Portal>
        <SelectPrimitive.Content
          position="popper"
          sideOffset={4}
          className="animate-content z-[90] max-h-[320px] min-w-[var(--radix-select-trigger-width)] overflow-hidden rounded-lg border border-[var(--border-color)] bg-[var(--bg-panel)] p-1 shadow-[var(--shadow-panel)]"
        >
          <SelectPrimitive.Viewport>
            {options.map(option => (
              <SelectPrimitive.Item
                key={option.value === '' ? NONE : option.value}
                value={option.value === '' ? NONE : option.value}
                disabled={option.disabled}
                className="relative flex h-8 cursor-pointer select-none items-center rounded-sm px-2.5 pr-8 text-[13px] outline-none data-[disabled]:pointer-events-none data-[disabled]:opacity-45 data-[highlighted]:bg-[var(--bg-hover)]"
              >
                <SelectPrimitive.ItemText>{option.label}</SelectPrimitive.ItemText>
                <SelectPrimitive.ItemIndicator className="absolute right-2.5 text-[var(--accent)]">
                  <Check size={14} />
                </SelectPrimitive.ItemIndicator>
              </SelectPrimitive.Item>
            ))}
          </SelectPrimitive.Viewport>
        </SelectPrimitive.Content>
      </SelectPrimitive.Portal>
    </SelectPrimitive.Root>
  )
}

export function Switch({
  checked,
  onCheckedChange,
  disabled,
  label,
}: {
  checked: boolean
  onCheckedChange: (checked: boolean) => void
  disabled?: boolean
  label?: string
}) {
  const state = checked ? 'checked' : 'unchecked'
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      data-state={state}
      disabled={disabled}
      onClick={() => onCheckedChange(!checked)}
      className="relative h-5 w-9 shrink-0 rounded-full border border-[var(--border-color)] bg-[var(--bg-surface)] transition-colors focus-ring data-[state=checked]:border-transparent data-[state=checked]:bg-[var(--accent)] disabled:opacity-50"
    >
      <span
        data-state={state}
        className="block h-3.5 w-3.5 translate-x-[2px] rounded-full bg-[var(--text-muted)] shadow-sm transition-transform data-[state=checked]:translate-x-[18px] data-[state=checked]:bg-[var(--accent-fg)]"
      />
    </button>
  )
}

export function Tooltip({
  label,
  children,
  side = 'bottom',
}: {
  label: string
  children: ReactNode
  side?: 'top' | 'right' | 'bottom' | 'left'
}) {
  return (
    <TooltipPrimitive.Root delayDuration={250}>
      <TooltipPrimitive.Trigger asChild>{children}</TooltipPrimitive.Trigger>
      <TooltipPrimitive.Portal>
        <TooltipPrimitive.Content
          side={side}
          sideOffset={6}
          className="animate-fade-up z-[100] max-w-[280px] rounded-md border border-[var(--border-color)] bg-[var(--bg-panel)] px-2 py-1 text-[11.5px] leading-snug text-[var(--text-primary)] shadow-[var(--shadow-panel)]"
        >
          {label}
        </TooltipPrimitive.Content>
      </TooltipPrimitive.Portal>
    </TooltipPrimitive.Root>
  )
}

export function TooltipProvider({ children }: { children: ReactNode }) {
  return <TooltipPrimitive.Provider delayDuration={250}>{children}</TooltipPrimitive.Provider>
}

const modalWidths = {
  sm: 'max-w-[440px]',
  md: 'max-w-[560px]',
  lg: 'max-w-[720px]',
  xl: 'max-w-[880px]',
}

export interface ModalProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description?: string
  icon?: ReactNode
  size?: keyof typeof modalWidths
  children: ReactNode
  footer?: ReactNode
}

export function Modal({
  open,
  onOpenChange,
  title,
  description,
  icon,
  size = 'md',
  children,
  footer,
}: ModalProps) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="animate-overlay fixed inset-0 z-[70] bg-black/60" />
        {/* Flexbox centering on purpose: `transform`/`backdrop-filter` on a
            WebKitGTK layer renders fractional pixels and the whole dialog
            turns blurry. */}
        <div className="pointer-events-none fixed inset-0 z-[71] flex items-center justify-center p-6">
          <Dialog.Content
            {...(!description ? { 'aria-describedby': undefined } : {})}
            className={cn(
              'animate-content pointer-events-auto relative flex max-h-[86vh] w-full flex-col overflow-hidden rounded-xl border border-[var(--border-color)] bg-[var(--bg-panel)] shadow-[var(--shadow-panel)] focus:outline-none',
              modalWidths[size],
            )}
          >
          <div className="flex items-start justify-between gap-4 border-b border-[var(--border-color)] px-5 py-4">
            <div className="flex min-w-0 items-start gap-3">
              {icon ? (
                <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-[var(--accent-tint)] text-[var(--accent)]">
                  {icon}
                </span>
              ) : null}
              <div className="min-w-0">
                <Dialog.Title className="text-[15px] font-semibold tracking-tight text-[var(--text-primary)]">
                  {title}
                </Dialog.Title>
                {description ? (
                  <Dialog.Description className="mt-0.5 text-[12.5px] leading-snug text-[var(--text-muted)]">
                    {description}
                  </Dialog.Description>
                ) : null}
              </div>
            </div>
            <Dialog.Close asChild>
              <IconButton label="Close dialog">
                <X size={16} />
              </IconButton>
            </Dialog.Close>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
          {footer ? (
            <div className="flex items-center justify-end gap-2 border-t border-[var(--border-color)] bg-[var(--bg-canvas)]/40 px-5 py-3.5">
              {footer}
            </div>
          ) : null}
          </Dialog.Content>
        </div>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

export function PaneHeader({
  title,
  icon,
  badge,
  actions,
  onClose,
  parentLabel = 'Connections',
}: {
  title: string
  icon?: ReactNode
  badge?: ReactNode
  actions?: ReactNode
  onClose: () => void
  parentLabel?: string
}) {
  return (
    <div className="flex h-12 shrink-0 items-center justify-between gap-3 border-b border-[var(--border-color)] px-5">
      <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1.5 text-[13px]">
        <button
          type="button"
          onClick={onClose}
          className="focus-ring shrink-0 rounded px-1.5 py-0.5 font-medium text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
        >
          {parentLabel}
        </button>
        <ChevronRight size={13} className="shrink-0 text-[var(--text-muted)]/70" aria-hidden="true" />
        <div className="flex min-w-0 items-center gap-2 pl-0.5">
          {icon}
          <h1 className="truncate font-semibold tracking-tight text-[var(--text-primary)]">
            {title}
          </h1>
          {badge}
        </div>
      </nav>
      {actions ? <div className="flex shrink-0 items-center gap-3">{actions}</div> : null}
    </div>
  )
}

export function SectionHeading({
  title,
  description,
  children,
}: {
  title: string
  description?: string
  children?: ReactNode
}) {
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="min-w-0">
        <h3 className="text-[13.5px] font-semibold text-[var(--text-primary)]">{title}</h3>
        {description ? (
          <p className="mt-0.5 text-xs leading-relaxed text-[var(--text-muted)]">{description}</p>
        ) : null}
      </div>
      {children}
    </div>
  )
}

export function KeyValueRow({
  label,
  children,
  mono,
}: {
  label: string
  children: ReactNode
  mono?: boolean
}) {
  return (
    <div className="flex min-h-[34px] items-start justify-between gap-4 border-b border-[var(--border-color)]/60 px-3 py-2 last:border-b-0">
      <span className="shrink-0 pt-px text-[11.5px] font-medium text-[var(--text-secondary)]">{label}</span>
      <span
        className={cn(
          'min-w-0 break-words text-right text-[13px] font-medium text-[var(--text-primary)]',
          mono && 'mono text-[12.5px]',
        )}
      >
        {children}
      </span>
    </div>
  )
}
