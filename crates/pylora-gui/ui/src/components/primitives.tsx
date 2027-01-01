import {
  Children,
  cloneElement,
  createContext,
  isValidElement,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type CSSProperties,
  type HTMLAttributes,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type ReactElement,
  type ReactNode,
  type Ref,
  type RefCallback,
  type RefObject,
} from 'react'
import { createPortal } from 'react-dom'

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

type AnyProps = Record<string, unknown>
type AnyHandler = (event: unknown) => void

const EVENT_KEYS = [
  'onClick',
  'onKeyDown',
  'onContextMenu',
  'onMouseEnter',
  'onMouseLeave',
  'onFocus',
  'onBlur',
] as const

function mergeClassNames(...values: Array<unknown>): string | undefined {
  const parts = values.filter((value): value is string => typeof value === 'string' && value.length > 0)
  return parts.length > 0 ? parts.join(' ') : undefined
}

function composeRefs<T>(...refs: Array<Ref<T> | null | undefined>): RefCallback<T> {
  return node => {
    for (const ref of refs) {
      if (!ref) continue
      if (typeof ref === 'function') {
        ref(node)
      } else {
        ;(ref as { current: T | null }).current = node
      }
    }
  }
}

function mergeHandlers<E>(...handlers: Array<((event: E) => void) | null | undefined>): (event: E) => void {
  return event => {
    for (const handler of handlers) handler?.(event)
  }
}

function Slot({ children, ...slotProps }: { children?: ReactNode } & AnyProps) {
  if (!isValidElement(children)) return null

  const child = children as ReactElement<AnyProps>
  const childProps = child.props as AnyProps
  const merged: AnyProps = { ...slotProps }

  if (slotProps.className !== undefined || childProps.className !== undefined) {
    merged.className = mergeClassNames(childProps.className, slotProps.className)
  }

  for (const key of EVENT_KEYS) {
    const childHandler = childProps[key]
    const slotHandler = slotProps[key]
    if (typeof childHandler === 'function' && typeof slotHandler === 'function') {
      merged[key] = mergeHandlers(childHandler as AnyHandler, slotHandler as AnyHandler)
    } else if (typeof slotHandler === 'function') {
      merged[key] = slotHandler
    } else if (typeof childHandler === 'function') {
      merged[key] = childHandler
    }
  }

  for (const key of Object.keys(slotProps)) {
    if (!key.startsWith('aria-')) continue
    const childValue = childProps[key]
    const slotValue = slotProps[key]
    if (typeof childValue === 'string' && typeof slotValue === 'string' && childValue && slotValue) {
      merged[key] = `${childValue} ${slotValue}`
    }
  }

  if (slotProps.style && childProps.style) {
    merged.style = { ...(childProps.style as object), ...(slotProps.style as object) }
  }

  const childRef = childProps.ref ?? (child as unknown as { ref?: Ref<unknown> }).ref
  if (slotProps.ref !== undefined || childRef !== undefined) {
    merged.ref = composeRefs(slotProps.ref as Ref<unknown>, childRef as Ref<unknown>)
  }

  const definedSlotProps: AnyProps = {}
  for (const [key, value] of Object.entries(merged)) {
    if (value !== undefined) definedSlotProps[key] = value
  }
  const finalProps = { ...childProps, ...definedSlotProps }
  return cloneElement(child, finalProps)
}

interface RectLike {
  left: number
  right: number
  top: number
  bottom: number
  width: number
  height: number
}

type Side = 'top' | 'right' | 'bottom' | 'left'
type Align = 'start' | 'center' | 'end'

function clampToViewport(
  left: number,
  top: number,
  width: number,
  height: number,
  margin = 8,
): { left: number; top: number } {
  const viewportWidth = window.innerWidth
  const viewportHeight = window.innerHeight
  const maxWidth = Math.max(0, viewportWidth - margin * 2)
  const maxHeight = Math.max(0, viewportHeight - margin * 2)
  const nextLeft = width <= maxWidth ? Math.max(margin, Math.min(left, viewportWidth - margin - width)) : margin
  const nextTop = height <= maxHeight ? Math.max(margin, Math.min(top, viewportHeight - margin - height)) : margin
  return { left: nextLeft, top: nextTop }
}

function computeAnchoredPosition(
  rect: RectLike,
  width: number,
  height: number,
  options: { side?: Side; align?: Align; sideOffset?: number; margin?: number } = {},
): { left: number; top: number } {
  const { side = 'bottom', align = 'start', sideOffset = 0, margin = 8 } = options
  const viewportWidth = window.innerWidth
  const viewportHeight = window.innerHeight

  let left = rect.left
  let top = rect.bottom + sideOffset
  if (align === 'center') left = rect.left + (rect.width - width) / 2
  else if (align === 'end') left = rect.right - width

  if (side === 'top') {
    top = rect.top - sideOffset - height
    if (top < margin && rect.bottom + sideOffset + height <= viewportHeight - margin) {
      top = rect.bottom + sideOffset
    }
  } else if (side === 'bottom') {
    top = rect.bottom + sideOffset
    if (top + height > viewportHeight - margin && rect.top - sideOffset - height >= margin) {
      top = rect.top - sideOffset - height
    }
  } else if (side === 'left') {
    top = rect.top + (rect.height - height) / 2
    left = rect.left - sideOffset - width
    if (left < margin && rect.right + sideOffset + width <= viewportWidth - margin) {
      left = rect.right + sideOffset
    }
  } else if (side === 'right') {
    top = rect.top + (rect.height - height) / 2
    left = rect.right + sideOffset
    if (left + width > viewportWidth - margin && rect.left - sideOffset - width >= margin) {
      left = rect.left - sideOffset - width
    }
  }

  return clampToViewport(left, top, width, height, margin)
}

function useAnchoredPosition(
  open: boolean,
  triggerRef: RefObject<HTMLElement | null>,
  contentRef: RefObject<HTMLElement | null>,
  options: { side?: Side; align?: Align; sideOffset?: number } = {},
): { left: number; top: number; triggerWidth: number; triggerRect: DOMRect | null } {
  const { side = 'bottom', align = 'start', sideOffset = 0 } = options
  const [position, setPosition] = useState({ left: 0, top: 0, triggerWidth: 0 })
  const [triggerRect, setTriggerRect] = useState<DOMRect | null>(null)

  useLayoutEffect(() => {
    if (!open) return
    const update = () => {
      const trigger = triggerRef.current
      const content = contentRef.current
      if (!trigger || !content) return
      const rect = trigger.getBoundingClientRect()
      const width = Math.max(content.offsetWidth, rect.width)
      const height = content.offsetHeight
      const next = computeAnchoredPosition(rect, width, height, { side, align, sideOffset })
      setTriggerRect(rect)
      setPosition({ left: next.left, top: next.top, triggerWidth: rect.width })
    }
    update()
    window.addEventListener('resize', update)
    return () => window.removeEventListener('resize', update)
  }, [open, triggerRef, contentRef, side, align, sideOffset])

  return { ...position, triggerRect }
}

function useDismissableLayer(
  open: boolean,
  onClose: () => void,
  contentRef: RefObject<HTMLElement | null>,
  triggerRef?: RefObject<HTMLElement | null>,
) {
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose

  useEffect(() => {
    if (!open) return
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return
      event.preventDefault()
      event.stopImmediatePropagation()
      onCloseRef.current()
      const trigger = triggerRef?.current
      if (trigger && typeof trigger.focus === 'function') trigger.focus()
    }
    const handlePointerDown = (event: PointerEvent) => {
      const target = event.target as Node | null
      if (!target) return
      if (contentRef.current?.contains(target)) return
      if (triggerRef?.current?.contains(target)) return
      onCloseRef.current()
    }
    document.addEventListener('keydown', handleKeyDown, true)
    document.addEventListener('pointerdown', handlePointerDown, true)
    return () => {
      document.removeEventListener('keydown', handleKeyDown, true)
      document.removeEventListener('pointerdown', handlePointerDown, true)
    }
  }, [open, contentRef, triggerRef])
}

function useFocusTrap(active: boolean, containerRef: RefObject<HTMLElement | null>) {
  useEffect(() => {
    if (!active) return
    const container = containerRef.current
    if (!container) return
    const selector =
      'a[href],button:not([disabled]),input:not([disabled]),textarea:not([disabled]),select:not([disabled]),[tabindex]:not([tabindex="-1"])'

    const getFocusable = () =>
      Array.from(container.querySelectorAll<HTMLElement>(selector)).filter(
        element =>
          !element.hasAttribute('disabled') &&
          element.getAttribute('aria-hidden') !== 'true' &&
          element.getClientRects().length > 0,
      )

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Tab') return
      const nodes = getFocusable()
      if (nodes.length === 0) {
        event.preventDefault()
        container.focus()
        return
      }
      const first = nodes[0]
      const last = nodes[nodes.length - 1]
      const activeElement = document.activeElement
      if (event.shiftKey) {
        if (activeElement === first || activeElement === container || !container.contains(activeElement)) {
          event.preventDefault()
          last.focus()
        }
      } else if (activeElement === last || !container.contains(activeElement)) {
        event.preventDefault()
        first.focus()
      }
    }

    document.addEventListener('keydown', handleKeyDown, true)
    if (!container.contains(document.activeElement)) container.focus()
    return () => {
      document.removeEventListener('keydown', handleKeyDown, true)
    }
  }, [active, containerRef])
}

function extractText(node: ReactNode): string {
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(extractText).join('')
  if (isValidElement(node)) {
    return extractText((node.props as { children?: ReactNode }).children)
  }
  return ''
}

function composeHandler<E>(
  original: ((event: E) => void) | undefined,
  ours: ((event: E) => void) | undefined,
): ((event: E) => void) | undefined {
  if (original && ours) return mergeHandlers(original, ours)
  return ours ?? original
}

// ---------------------------------------------------------------------------
// Dialog
// ---------------------------------------------------------------------------

interface DialogContextValue {
  open: boolean
  onOpenChange: (open: boolean) => void
  titleId: string
  descriptionId: string
}

const DialogContext = createContext<DialogContextValue | null>(null)

function useDialogContext(): DialogContextValue {
  const context = useContext(DialogContext)
  if (!context) throw new Error('Dialog components must be rendered inside Dialog.Root')
  return context
}

export interface DialogRootProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  children?: ReactNode
}

function DialogRoot({ open, onOpenChange, children }: DialogRootProps) {
  const titleId = useId()
  const descriptionId = useId()
  const previousOpenRef = useRef(open)
  const wasOpenRef = useRef(open)
  const openerRef = useRef<HTMLElement | null>(null)

  if (open && !previousOpenRef.current && typeof document !== 'undefined') {
    openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
  }
  previousOpenRef.current = open

  useEffect(() => {
    if (open) {
      wasOpenRef.current = true
      return
    }
    if (!wasOpenRef.current) return
    wasOpenRef.current = false
    const opener = openerRef.current
    openerRef.current = null
    if (!opener || !document.contains(opener)) return
    const activeElement = document.activeElement
    if (
      activeElement instanceof HTMLElement &&
      activeElement !== opener &&
      activeElement.closest('[role="dialog"]')
    ) {
      return
    }
    opener.focus()
  }, [open])

  const value = useMemo(
    () => ({ open, onOpenChange, titleId, descriptionId }),
    [open, onOpenChange, titleId, descriptionId],
  )
  return <DialogContext.Provider value={value}>{children}</DialogContext.Provider>
}

function DialogPortal({ children }: { children?: ReactNode }) {
  const context = useDialogContext()
  if (!context.open) return null
  return createPortal(children, document.body)
}

function DialogOverlay({ className, onClick, ...props }: HTMLAttributes<HTMLDivElement>) {
  const context = useDialogContext()
  return (
    <div
      data-state="open"
      className={className}
      onClick={event => {
        onClick?.(event)
        if (!event.defaultPrevented) context.onOpenChange(false)
      }}
      {...props}
    />
  )
}

function DialogContent({
  className,
  children,
  onKeyDown,
  ...props
}: HTMLAttributes<HTMLDivElement>) {
  const context = useDialogContext()
  const contentRef = useRef<HTMLDivElement>(null)
  useFocusTrap(context.open, contentRef)

  const hasDescribedBy = Object.prototype.hasOwnProperty.call(props, 'aria-describedby')
  const describedBy = hasDescribedBy
    ? (props as Record<string, unknown>)['aria-describedby']
    : context.descriptionId
  const hasLabelledBy = Object.prototype.hasOwnProperty.call(props, 'aria-labelledby')
  const labelledBy = hasLabelledBy
    ? (props as Record<string, unknown>)['aria-labelledby']
    : context.titleId

  return (
    <div
      ref={contentRef}
      role="dialog"
      aria-modal="true"
      data-state="open"
      tabIndex={-1}
      {...props}
      aria-labelledby={labelledBy as string | undefined}
      aria-describedby={describedBy as string | undefined}
      className={className}
      onKeyDown={event => {
        onKeyDown?.(event)
        if (event.key === 'Escape' && !event.defaultPrevented) {
          event.preventDefault()
          event.stopPropagation()
          context.onOpenChange(false)
        }
      }}
    >
      {children}
    </div>
  )
}

function DialogTitle({ className, ...props }: HTMLAttributes<HTMLHeadingElement>) {
  const context = useDialogContext()
  return <h2 id={context.titleId} className={className} {...props} />
}

function DialogDescription({ className, ...props }: HTMLAttributes<HTMLParagraphElement>) {
  const context = useDialogContext()
  return <p id={context.descriptionId} className={className} {...props} />
}

function DialogClose({
  asChild,
  className,
  children,
  onClick,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { asChild?: boolean }) {
  const context = useDialogContext()
  const handleClick = (event: ReactMouseEvent<HTMLElement>) => {
    onClick?.(event as ReactMouseEvent<HTMLButtonElement>)
    if (!event.defaultPrevented) context.onOpenChange(false)
  }
  if (asChild) {
    return (
      <Slot onClick={handleClick} {...props}>
        {children}
      </Slot>
    )
  }
  return (
    <button type="button" className={className} onClick={handleClick} {...props}>
      {children}
    </button>
  )
}

export const Dialog = {
  Root: DialogRoot,
  Portal: DialogPortal,
  Overlay: DialogOverlay,
  Content: DialogContent,
  Title: DialogTitle,
  Description: DialogDescription,
  Close: DialogClose,
}

// ---------------------------------------------------------------------------
// Select
// ---------------------------------------------------------------------------

interface SelectItemRecord {
  label: string
  disabled: boolean
}

interface SelectContextValue {
  value: string
  onValueChange: (value: string) => void
  disabled: boolean
  open: boolean
  setOpen: (open: boolean) => void
  triggerRef: RefObject<HTMLButtonElement | null>
  highlighted: string | null
  setHighlighted: (value: string | null) => void
  getLabel: (value: string) => string | undefined
  registerItem: (value: string, label: string, disabled: boolean) => void
  unregisterItem: (value: string) => void
}

const SelectContext = createContext<SelectContextValue | null>(null)

function useSelectContext(): SelectContextValue {
  const context = useContext(SelectContext)
  if (!context) throw new Error('Select components must be rendered inside Select.Root')
  return context
}

export interface SelectRootProps {
  value: string
  onValueChange: (value: string) => void
  disabled?: boolean
  children?: ReactNode
}

function SelectRoot({ value, onValueChange, disabled = false, children }: SelectRootProps) {
  const [open, setOpen] = useState(false)
  const [highlighted, setHighlighted] = useState<string | null>(null)
  const [registryVersion, setRegistryVersion] = useState(0)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const itemsRef = useRef(new Map<string, SelectItemRecord>())

  const scannedLabels = useMemo(() => {
    const labels = new Map<string, string>()
    const visit = (node: ReactNode) => {
      Children.forEach(node, child => {
        if (!isValidElement(child)) return
        const props = child.props as { value?: unknown; children?: ReactNode }
        if (child.type === SelectItem && typeof props.value === 'string') {
          labels.set(props.value, extractText(props.children))
          return
        }
        if (props.children !== undefined) visit(props.children)
      })
    }
    visit(children)
    return labels
  }, [children])

  const registerItem = useCallback((itemValue: string, label: string, itemDisabled: boolean) => {
    const current = itemsRef.current.get(itemValue)
    if (current && current.label === label && current.disabled === itemDisabled) return
    itemsRef.current.set(itemValue, { label, disabled: itemDisabled })
    setRegistryVersion(version => version + 1)
  }, [])

  const unregisterItem = useCallback((itemValue: string) => {
    if (!itemsRef.current.has(itemValue)) return
    itemsRef.current.delete(itemValue)
    setRegistryVersion(version => version + 1)
  }, [])

  const getLabel = useCallback(
    (itemValue: string) => itemsRef.current.get(itemValue)?.label ?? scannedLabels.get(itemValue),
    [scannedLabels],
  )

  void registryVersion

  const contextValue = useMemo<SelectContextValue>(
    () => ({
      value,
      onValueChange,
      disabled,
      open,
      setOpen,
      triggerRef,
      highlighted,
      setHighlighted,
      getLabel,
      registerItem,
      unregisterItem,
    }),
    [value, onValueChange, disabled, open, highlighted, getLabel, registerItem, unregisterItem],
  )

  return <SelectContext.Provider value={contextValue}>{children}</SelectContext.Provider>
}

function SelectTrigger({
  className,
  children,
  onClick,
  onKeyDown,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement>) {
  const context = useSelectContext()
  const selectedLabel = context.getLabel(context.value)
  const openMenu = () => {
    if (context.disabled) return
    context.setOpen(true)
  }
  return (
    <button
      ref={context.triggerRef}
      type="button"
      role="combobox"
      aria-expanded={context.open}
      aria-haspopup="listbox"
      disabled={context.disabled}
      data-placeholder={!selectedLabel ? '' : undefined}
      data-state={context.open ? 'open' : 'closed'}
      className={className}
      onClick={event => {
        onClick?.(event)
        if (event.defaultPrevented || context.disabled) return
        context.setOpen(!context.open)
      }}
      onKeyDown={event => {
        onKeyDown?.(event)
        if (event.defaultPrevented || context.disabled) return
        if (event.key === 'ArrowDown' || event.key === 'ArrowUp' || event.key === 'Enter' || event.key === ' ') {
          event.preventDefault()
          openMenu()
        } else if (event.key === 'Escape' && context.open) {
          event.preventDefault()
          context.setOpen(false)
          context.triggerRef.current?.focus()
        }
      }}
      {...props}
    >
      {children}
    </button>
  )
}

function SelectValue({ placeholder = '', className }: { placeholder?: string; className?: string }) {
  const context = useSelectContext()
  const label = context.getLabel(context.value)
  return (
    <span className={className} data-placeholder={label ? undefined : ''}>
      {label || placeholder}
    </span>
  )
}

function SelectIcon({ className, children, ...props }: HTMLAttributes<HTMLSpanElement>) {
  return (
    <span aria-hidden="true" className={className} {...props}>
      {children}
    </span>
  )
}

function SelectPortal({ children }: { children?: ReactNode }) {
  const context = useSelectContext()
  if (!context.open) return null
  return createPortal(children, document.body)
}

function SelectContent({
  className,
  children,
  side = 'bottom',
  sideOffset = 4,
  position: _position,
  onKeyDown,
  style,
  ...props
}: HTMLAttributes<HTMLDivElement> & {
  position?: 'popper' | 'item-aligned'
  sideOffset?: number
  side?: Side
}) {
  void _position
  const context = useSelectContext()
  const contentRef = useRef<HTMLDivElement>(null)
  const open = context.open
  const { left, top, triggerWidth } = useAnchoredPosition(open, context.triggerRef, contentRef, {
    side,
    align: 'start',
    sideOffset,
  })

  useDismissableLayer(open, () => context.setOpen(false), contentRef, context.triggerRef)

  const getEnabledOptions = useCallback(() => {
    const root = contentRef.current
    if (!root) return [] as Array<{ value: string; element: HTMLElement }>
    const nodes = Array.from(root.querySelectorAll<HTMLElement>('[role="option"]:not([data-disabled])'))
    return nodes.map(element => ({ value: element.dataset.value ?? '', element }))
  }, [])

  useLayoutEffect(() => {
    if (!open) return
    const options = getEnabledOptions()
    if (options.length === 0) return
    const selected = options.find(option => option.value === context.value)
    const initial = selected?.value ?? options[0].value
    context.setHighlighted(initial)
    const element = options.find(option => option.value === initial)?.element
    element?.scrollIntoView({ block: 'nearest' })
    contentRef.current?.focus({ preventScroll: true })
    // Only initialise when the content opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  const moveHighlight = (direction: 1 | -1 | 'first' | 'last') => {
    const options = getEnabledOptions()
    if (options.length === 0) return
    const currentIndex = options.findIndex(option => option.value === context.highlighted)
    let nextIndex = currentIndex
    if (direction === 'first') nextIndex = 0
    else if (direction === 'last') nextIndex = options.length - 1
    else if (direction === 1) nextIndex = currentIndex < 0 ? 0 : (currentIndex + 1) % options.length
    else nextIndex = currentIndex < 0 ? options.length - 1 : (currentIndex - 1 + options.length) % options.length
    const next = options[nextIndex]
    context.setHighlighted(next.value)
    next.element.scrollIntoView({ block: 'nearest' })
  }

  const commitHighlighted = () => {
    const value = context.highlighted
    if (value === null) return
    const options = Array.from(
      contentRef.current?.querySelectorAll<HTMLElement>('[role="option"]') ?? [],
    )
    const record = options.find(option => option.dataset.value === value)
    if (!record || record.hasAttribute('data-disabled')) return
    context.onValueChange(value)
    context.setOpen(false)
  }

  return (
    <div
      ref={contentRef}
      role="listbox"
      tabIndex={-1}
      data-state="open"
      className={className}
      style={
        {
          position: 'fixed',
          left,
          top,
          minWidth: triggerWidth,
          '--radix-select-trigger-width': `${triggerWidth}px`,
          ...style,
        } as CSSProperties
      }
      onKeyDown={event => {
        onKeyDown?.(event)
        if (event.defaultPrevented) return
        if (event.key === 'ArrowDown') {
          event.preventDefault()
          moveHighlight(1)
        } else if (event.key === 'ArrowUp') {
          event.preventDefault()
          moveHighlight(-1)
        } else if (event.key === 'Home') {
          event.preventDefault()
          moveHighlight('first')
        } else if (event.key === 'End') {
          event.preventDefault()
          moveHighlight('last')
        } else if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault()
          commitHighlighted()
        }
      }}
      {...props}
    >
      {children}
    </div>
  )
}

function SelectViewport({ children, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div {...props}>{children}</div>
}

function SelectItem({
  value,
  disabled = false,
  className,
  children,
  onClick,
  onMouseEnter,
  ...props
}: HTMLAttributes<HTMLDivElement> & { value: string; disabled?: boolean }) {
  const context = useSelectContext()
  const isSelected = context.value === value
  const isHighlighted = context.highlighted === value
  const label = extractText(children)

  const { registerItem, unregisterItem } = context

  useEffect(() => {
    registerItem(value, label, disabled)
    return () => unregisterItem(value)
  }, [registerItem, unregisterItem, value, label, disabled])

  return (
    <div
      role="option"
      aria-selected={isSelected}
      aria-disabled={disabled || undefined}
      data-value={value}
      data-disabled={disabled ? '' : undefined}
      data-highlighted={isHighlighted ? '' : undefined}
      className={className}
      onClick={event => {
        onClick?.(event)
        if (disabled || event.defaultPrevented) return
        context.onValueChange(value)
        context.setOpen(false)
      }}
      onMouseEnter={event => {
        onMouseEnter?.(event)
        if (!disabled) context.setHighlighted(value)
      }}
      {...props}
    >
      <SelectItemValueContext.Provider value={value}>{children}</SelectItemValueContext.Provider>
    </div>
  )
}

function SelectItemText({ className, children, ...props }: HTMLAttributes<HTMLSpanElement>) {
  return (
    <span className={className} {...props}>
      {children}
    </span>
  )
}

const SelectItemValueContext = createContext<string | null>(null)

function SelectItemIndicator({ className, children, ...props }: HTMLAttributes<HTMLSpanElement>) {
  const context = useSelectContext()
  const value = useContext(SelectItemValueContext)
  if (value === null || context.value !== value) return null
  return (
    <span className={className} {...props}>
      {children}
    </span>
  )
}

export const Select = {
  Root: SelectRoot,
  Trigger: SelectTrigger,
  Value: SelectValue,
  Icon: SelectIcon,
  Portal: SelectPortal,
  Content: SelectContent,
  Viewport: SelectViewport,
  Item: SelectItem,
  ItemText: SelectItemText,
  ItemIndicator: SelectItemIndicator,
}

// ---------------------------------------------------------------------------
// Tooltip
// ---------------------------------------------------------------------------

interface TooltipProviderContextValue {
  delayDuration: number
}

const TooltipProviderContext = createContext<TooltipProviderContextValue>({ delayDuration: 250 })

function TooltipProvider({
  delayDuration = 250,
  children,
}: {
  delayDuration?: number
  children?: ReactNode
}) {
  const value = useMemo(() => ({ delayDuration }), [delayDuration])
  return <TooltipProviderContext.Provider value={value}>{children}</TooltipProviderContext.Provider>
}

interface TooltipContextValue {
  open: boolean
  triggerRef: RefObject<HTMLElement | null>
  scheduleOpen: () => void
  close: () => void
  contentId: string
}

const TooltipContext = createContext<TooltipContextValue | null>(null)

function useTooltipContext(): TooltipContextValue {
  const context = useContext(TooltipContext)
  if (!context) throw new Error('Tooltip components must be rendered inside Tooltip.Root')
  return context
}

function TooltipRoot({
  delayDuration,
  children,
}: {
  delayDuration?: number
  children?: ReactNode
}) {
  const provider = useContext(TooltipProviderContext)
  const delay = delayDuration ?? provider.delayDuration
  const [open, setOpen] = useState(false)
  const triggerRef = useRef<HTMLElement>(null)
  const timerRef = useRef<number | null>(null)
  const contentId = useId()

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current)
      timerRef.current = null
    }
  }, [])

  const close = useCallback(() => {
    clearTimer()
    setOpen(false)
  }, [clearTimer])

  const scheduleOpen = useCallback(() => {
    clearTimer()
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null
      setOpen(true)
    }, delay)
  }, [clearTimer, delay])

  useEffect(() => () => clearTimer(), [clearTimer])

  useEffect(() => {
    if (!open) return
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') close()
    }
    const handlePointerDown = () => close()
    document.addEventListener('keydown', handleKeyDown, true)
    document.addEventListener('pointerdown', handlePointerDown, true)
    return () => {
      document.removeEventListener('keydown', handleKeyDown, true)
      document.removeEventListener('pointerdown', handlePointerDown, true)
    }
  }, [open, close])

  const value = useMemo<TooltipContextValue>(
    () => ({ open, triggerRef, scheduleOpen, close, contentId }),
    [open, scheduleOpen, close, contentId],
  )
  return <TooltipContext.Provider value={value}>{children}</TooltipContext.Provider>
}

function TooltipTrigger({
  asChild,
  children,
  ...props
}: HTMLAttributes<HTMLElement> & { asChild?: boolean }) {
  const context = useTooltipContext()
  const triggerProps: AnyProps = {
    ...props,
    ref: context.triggerRef,
    'aria-describedby': context.open ? context.contentId : (props as AnyProps)['aria-describedby'],
    onMouseEnter: composeHandler(props.onMouseEnter as ((event: unknown) => void) | undefined, context.scheduleOpen),
    onMouseLeave: composeHandler(props.onMouseLeave as ((event: unknown) => void) | undefined, context.close),
    onFocus: composeHandler(props.onFocus as ((event: unknown) => void) | undefined, context.scheduleOpen),
    onBlur: composeHandler(props.onBlur as ((event: unknown) => void) | undefined, context.close),
  }
  if (asChild) return <Slot {...triggerProps}>{children}</Slot>
  return <span {...triggerProps}>{children}</span>
}

function TooltipPortal({ children }: { children?: ReactNode }) {
  const context = useTooltipContext()
  if (!context.open) return null
  return createPortal(children, document.body)
}

function TooltipContent({
  side = 'top',
  sideOffset = 0,
  className,
  children,
  style,
  ...props
}: HTMLAttributes<HTMLDivElement> & { side?: Side; sideOffset?: number }) {
  const context = useTooltipContext()
  const contentRef = useRef<HTMLDivElement>(null)
  const { left, top } = useAnchoredPosition(context.open, context.triggerRef, contentRef, {
    side,
    align: 'center',
    sideOffset,
  })
  return (
    <div
      ref={contentRef}
      id={context.contentId}
      role="tooltip"
      className={className}
      style={{ position: 'fixed', left, top, pointerEvents: 'none', ...style }}
      {...props}
    >
      {children}
    </div>
  )
}

export const Tooltip = {
  Provider: TooltipProvider,
  Root: TooltipRoot,
  Trigger: TooltipTrigger,
  Portal: TooltipPortal,
  Content: TooltipContent,
}

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------

interface TabsContextValue {
  value: string
  onValueChange: (value: string) => void
}

const TabsContext = createContext<TabsContextValue | null>(null)

function useTabsContext(): TabsContextValue {
  const context = useContext(TabsContext)
  if (!context) throw new Error('Tabs components must be rendered inside Tabs.Root')
  return context
}

function TabsRoot({
  value,
  onValueChange,
  className,
  children,
}: {
  value: string
  onValueChange: (value: string) => void
  className?: string
  children?: ReactNode
}) {
  const contextValue = useMemo(() => ({ value, onValueChange }), [value, onValueChange])
  return (
    <TabsContext.Provider value={contextValue}>
      <div className={className}>{children}</div>
    </TabsContext.Provider>
  )
}

function TabsList({ className, children, onKeyDown, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      role="tablist"
      className={className}
      onKeyDown={event => {
        onKeyDown?.(event)
        if (event.defaultPrevented) return
        const list = event.currentTarget
        const tabs = Array.from(list.querySelectorAll<HTMLButtonElement>('[role="tab"]:not(:disabled)'))
        if (tabs.length === 0) return
        const currentIndex = tabs.indexOf(document.activeElement as HTMLButtonElement)
        let nextIndex = currentIndex
        if (event.key === 'ArrowRight') nextIndex = currentIndex < 0 ? 0 : (currentIndex + 1) % tabs.length
        else if (event.key === 'ArrowLeft')
          nextIndex = currentIndex < 0 ? tabs.length - 1 : (currentIndex - 1 + tabs.length) % tabs.length
        else if (event.key === 'Home') nextIndex = 0
        else if (event.key === 'End') nextIndex = tabs.length - 1
        else return
        event.preventDefault()
        const next = tabs[nextIndex]
        next.focus()
        next.click()
      }}
      {...props}
    >
      {children}
    </div>
  )
}

function TabsTrigger({
  value,
  className,
  children,
  onClick,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { value: string }) {
  const context = useTabsContext()
  const active = context.value === value
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      data-state={active ? 'active' : 'inactive'}
      tabIndex={active ? 0 : -1}
      className={className}
      onClick={event => {
        onClick?.(event)
        if (!event.defaultPrevented) context.onValueChange(value)
      }}
      {...props}
    >
      {children}
    </button>
  )
}

function TabsContent({
  value,
  className,
  children,
  ...props
}: HTMLAttributes<HTMLDivElement> & { value: string }) {
  const context = useTabsContext()
  if (context.value !== value) return null
  return (
    <div role="tabpanel" data-state="active" className={className} {...props}>
      {children}
    </div>
  )
}

export const Tabs = {
  Root: TabsRoot,
  List: TabsList,
  Trigger: TabsTrigger,
  Content: TabsContent,
}

// ---------------------------------------------------------------------------
// Popover
// ---------------------------------------------------------------------------

interface PopoverContextValue {
  open: boolean
  onOpenChange: (open: boolean) => void
  triggerRef: RefObject<HTMLElement | null>
}

const PopoverContext = createContext<PopoverContextValue | null>(null)

function usePopoverContext(): PopoverContextValue {
  const context = useContext(PopoverContext)
  if (!context) throw new Error('Popover components must be rendered inside Popover.Root')
  return context
}

function PopoverRoot({
  open: controlledOpen,
  defaultOpen = false,
  onOpenChange,
  children,
}: {
  open?: boolean
  defaultOpen?: boolean
  onOpenChange?: (open: boolean) => void
  children?: ReactNode
}) {
  const [uncontrolledOpen, setUncontrolledOpen] = useState(defaultOpen)
  const isControlled = controlledOpen !== undefined
  const open = isControlled ? controlledOpen : uncontrolledOpen
  const triggerRef = useRef<HTMLElement>(null)

  const onOpenChangeStable = useRef(onOpenChange)
  onOpenChangeStable.current = onOpenChange

  const setOpen = useCallback(
    (next: boolean) => {
      if (!isControlled) setUncontrolledOpen(next)
      onOpenChangeStable.current?.(next)
    },
    [isControlled],
  )

  const value = useMemo<PopoverContextValue>(
    () => ({ open, onOpenChange: setOpen, triggerRef }),
    [open, setOpen, triggerRef],
  )
  return <PopoverContext.Provider value={value}>{children}</PopoverContext.Provider>
}

function PopoverTrigger({
  asChild,
  children,
  onClick,
  ...props
}: HTMLAttributes<HTMLElement> & { asChild?: boolean }) {
  const context = usePopoverContext()
  const handleClick = (event: ReactMouseEvent<HTMLElement>) => {
    onClick?.(event)
    if (!event.defaultPrevented) context.onOpenChange(!context.open)
  }
  const triggerProps: AnyProps = {
    ...props,
    ref: context.triggerRef,
    'aria-expanded': context.open,
    'data-state': context.open ? 'open' : 'closed',
    onClick: handleClick,
  }
  if (asChild) return <Slot {...triggerProps}>{children}</Slot>
  return <button type="button" {...triggerProps}>{children}</button>
}

function PopoverPortal({ children }: { children?: ReactNode }) {
  const context = usePopoverContext()
  if (!context.open) return null
  return createPortal(children, document.body)
}

function PopoverContent({
  align = 'center',
  side = 'bottom',
  sideOffset = 0,
  className,
  children,
  style,
  ...props
}: HTMLAttributes<HTMLDivElement> & { align?: Align; sideOffset?: number; side?: Side }) {
  const context = usePopoverContext()
  const contentRef = useRef<HTMLDivElement>(null)
  const { left, top } = useAnchoredPosition(context.open, context.triggerRef, contentRef, {
    side,
    align,
    sideOffset,
  })
  useDismissableLayer(context.open, () => context.onOpenChange(false), contentRef, context.triggerRef)
  return (
    <div
      ref={contentRef}
      data-state="open"
      className={className}
      style={{ position: 'fixed', left, top, ...style }}
      {...props}
    >
      {children}
    </div>
  )
}

function PopoverClose({
  asChild,
  className,
  children,
  onClick,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { asChild?: boolean }) {
  const context = usePopoverContext()
  const handleClick = (event: ReactMouseEvent<HTMLElement>) => {
    onClick?.(event as ReactMouseEvent<HTMLButtonElement>)
    context.onOpenChange(false)
  }
  if (asChild) {
    return (
      <Slot onClick={handleClick} {...props}>
        {children}
      </Slot>
    )
  }
  return (
    <button type="button" className={className} onClick={handleClick} {...props}>
      {children}
    </button>
  )
}

export const Popover = {
  Root: PopoverRoot,
  Trigger: PopoverTrigger,
  Portal: PopoverPortal,
  Content: PopoverContent,
  Close: PopoverClose,
}

// ---------------------------------------------------------------------------
// Shared menu implementation (DropdownMenu + ContextMenu)
// ---------------------------------------------------------------------------

interface MenuContextValue {
  open: boolean
  setOpen: (open: boolean) => void
  close: () => void
  triggerRef: RefObject<HTMLElement | null>
  point?: { x: number; y: number } | null
  setPoint?: (point: { x: number; y: number }) => void
}

const MenuContext = createContext<MenuContextValue | null>(null)

function useMenuContext(): MenuContextValue {
  const context = useContext(MenuContext)
  if (!context) throw new Error('Menu components must be rendered inside a menu Root')
  return context
}

function getEnabledMenuItems(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>('[role="menuitem"]:not([data-disabled])'))
}

function MenuContent({
  align = 'start',
  side = 'bottom',
  sideOffset = 0,
  className,
  children,
  style,
  onKeyDown,
  ...props
}: HTMLAttributes<HTMLDivElement> & { align?: Align; sideOffset?: number; side?: Side }) {
  const context = useMenuContext()
  const contentRef = useRef<HTMLDivElement>(null)
  const { left, top } = useAnchoredPosition(context.open, context.triggerRef, contentRef, {
    side,
    align,
    sideOffset,
  })
  const [pointPosition, setPointPosition] = useState({ left: 0, top: 0 })

  useLayoutEffect(() => {
    if (!context.open || !context.point) return
    const content = contentRef.current
    if (!content) return
    const update = () => {
      const rect = content.getBoundingClientRect()
      const next = clampToViewport(context.point!.x, context.point!.y, content.offsetWidth || rect.width, content.offsetHeight || rect.height)
      setPointPosition(next)
    }
    update()
    window.addEventListener('resize', update)
    return () => window.removeEventListener('resize', update)
  }, [context.open, context.point])

  useDismissableLayer(context.open, context.close, contentRef, context.triggerRef)

  useLayoutEffect(() => {
    if (!context.open) return
    const content = contentRef.current
    if (!content) return
    const items = getEnabledMenuItems(content)
    if (items.length > 0) items[0].focus()
    else content.focus()
  }, [context.open])

  if (!context.open) return null

  const position = context.point ? pointPosition : { left, top }
  const content = (
    <div
      ref={contentRef}
      role="menu"
      tabIndex={-1}
      data-state="open"
      className={className}
      style={{ position: 'fixed', left: position.left, top: position.top, ...style }}
      onKeyDown={event => {
        onKeyDown?.(event)
        if (event.defaultPrevented) return
        const menu = event.currentTarget
        const items = getEnabledMenuItems(menu)
        if (items.length === 0) return
        const currentIndex = items.indexOf(document.activeElement as HTMLElement)
        let nextIndex = currentIndex
        if (event.key === 'ArrowDown') nextIndex = currentIndex < 0 ? 0 : (currentIndex + 1) % items.length
        else if (event.key === 'ArrowUp')
          nextIndex = currentIndex < 0 ? items.length - 1 : (currentIndex - 1 + items.length) % items.length
        else if (event.key === 'Home') nextIndex = 0
        else if (event.key === 'End') nextIndex = items.length - 1
        else return
        event.preventDefault()
        items[nextIndex].focus()
      }}
      {...props}
    >
      {children}
    </div>
  )
  return createPortal(content, document.body)
}

function MenuLabel({ className, children, ...props }: HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={className} {...props}>
      {children}
    </div>
  )
}

function MenuSeparator({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div role="separator" className={className} {...props} />
}

function MenuItem({
  disabled = false,
  className,
  children,
  onSelect,
  onClick,
  onKeyDown,
  onPointerEnter,
  onFocus,
  onBlur,
  ...props
}: HTMLAttributes<HTMLDivElement> & {
  disabled?: boolean
  onSelect?: (event: ReactMouseEvent<HTMLDivElement> | ReactKeyboardEvent<HTMLDivElement>) => void
}) {
  const context = useMenuContext()
  const [highlighted, setHighlighted] = useState(false)
  const select = (event: ReactMouseEvent<HTMLDivElement> | ReactKeyboardEvent<HTMLDivElement>) => {
    if (disabled) return
    onSelect?.(event)
    context.close()
  }
  return (
    <div
      role="menuitem"
      tabIndex={disabled ? -1 : 0}
      aria-disabled={disabled || undefined}
      data-disabled={disabled ? '' : undefined}
      data-highlighted={highlighted ? '' : undefined}
      className={className}
      onClick={event => {
        onClick?.(event)
        if (event.defaultPrevented) return
        select(event)
      }}
      onKeyDown={event => {
        onKeyDown?.(event)
        if (event.defaultPrevented) return
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault()
          select(event)
        }
      }}
      onPointerEnter={event => {
        onPointerEnter?.(event)
        if (!disabled) setHighlighted(true)
      }}
      onPointerLeave={event => {
        if (!disabled) setHighlighted(false)
        void event
      }}
      onFocus={event => {
        onFocus?.(event)
        if (!disabled) setHighlighted(true)
      }}
      onBlur={event => {
        onBlur?.(event)
        setHighlighted(false)
      }}
      {...props}
    >
      {children}
    </div>
  )
}

// ---------------------------------------------------------------------------
// DropdownMenu
// ---------------------------------------------------------------------------

function DropdownMenuPortal({ children }: { children?: ReactNode }) {
  const context = useMenuContext()
  if (!context.open) return null
  return <>{children}</>
}

function DropdownMenuContent(
  props: HTMLAttributes<HTMLDivElement> & { align?: Align; sideOffset?: number; side?: Side },
) {
  return <MenuContent {...props} />
}

function DropdownMenuRoot({ children }: { children?: ReactNode }) {
  const [open, setOpen] = useState(false)
  const triggerRef = useRef<HTMLElement>(null)
  const close = useCallback(() => setOpen(false), [])
  const value = useMemo<MenuContextValue>(
    () => ({ open, setOpen, close, triggerRef }),
    [open, close],
  )
  return <MenuContext.Provider value={value}>{children}</MenuContext.Provider>
}

function DropdownMenuTrigger({
  asChild,
  children,
  onClick,
  onKeyDown,
  ...props
}: HTMLAttributes<HTMLElement> & { asChild?: boolean }) {
  const menu = useMenuContext()
  const triggerProps: AnyProps = {
    ...props,
    ref: menu.triggerRef,
    'aria-haspopup': 'menu',
    'aria-expanded': menu.open,
    'data-state': menu.open ? 'open' : 'closed',
    onClick: composeHandler(onClick as ((event: unknown) => void) | undefined, (event: unknown) => {
      if ((event as { defaultPrevented?: boolean }).defaultPrevented) return
      menu.setOpen(!menu.open)
    }),
    onKeyDown: composeHandler(onKeyDown as ((event: unknown) => void) | undefined, (event: unknown) => {
      const keyEvent = event as ReactKeyboardEvent<HTMLElement>
      if (keyEvent.defaultPrevented) return
      if (
        keyEvent.key === 'ArrowDown' ||
        keyEvent.key === 'ArrowUp' ||
        keyEvent.key === 'Enter' ||
        keyEvent.key === ' '
      ) {
        keyEvent.preventDefault()
        menu.setOpen(true)
      }
    }),
  }
  if (asChild) return <Slot {...triggerProps}>{children}</Slot>
  return <button type="button" {...triggerProps}>{children}</button>
}

export const DropdownMenu = {
  Root: DropdownMenuRoot,
  Trigger: DropdownMenuTrigger,
  Portal: DropdownMenuPortal,
  Content: DropdownMenuContent,
  Label: MenuLabel,
  Item: MenuItem,
  Separator: MenuSeparator,
}

// ---------------------------------------------------------------------------
// ContextMenu
// ---------------------------------------------------------------------------

function ContextMenuTrigger({
  asChild,
  children,
  onContextMenu,
  ...props
}: HTMLAttributes<HTMLElement> & { asChild?: boolean }) {
  const menu = useMenuContext()
  const triggerProps: AnyProps = {
    ...props,
    ref: menu.triggerRef,
    onContextMenu: composeHandler(
      onContextMenu as ((event: unknown) => void) | undefined,
      (event: unknown) => {
        const mouseEvent = event as ReactMouseEvent<HTMLElement>
        mouseEvent.preventDefault()
        menu.setPoint?.({ x: mouseEvent.clientX, y: mouseEvent.clientY })
        menu.setOpen(true)
      },
    ),
  }
  if (asChild) return <Slot {...triggerProps}>{children}</Slot>
  return <span {...triggerProps}>{children}</span>
}

function ContextMenuRoot({ children }: { children?: ReactNode }) {
  const [open, setOpen] = useState(false)
  const [point, setPoint] = useState<{ x: number; y: number } | null>(null)
  const triggerRef = useRef<HTMLElement>(null)
  const close = useCallback(() => setOpen(false), [])
  const value = useMemo<MenuContextValue>(
    () => ({ open, setOpen, close, triggerRef, point, setPoint }),
    [open, close, point],
  )
  return <MenuContext.Provider value={value}>{children}</MenuContext.Provider>
}

export const ContextMenu = {
  Root: ContextMenuRoot,
  Trigger: ContextMenuTrigger,
  Portal: DropdownMenuPortal,
  Content: DropdownMenuContent,
  Label: MenuLabel,
  Item: MenuItem,
  Separator: MenuSeparator,
}
