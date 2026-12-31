import { useEffect, useState, useCallback, useRef } from 'react'
import { createPortal } from 'react-dom'
import { X, CheckCircle2, Info, AlertTriangle, MoreHorizontal } from 'lucide-react'

// Building blocks shared by the Threat Intel, SBOM and Discovery pages.

// ── Tabs (the Inventory page's tab-toggle style) ──────────────────
// tabs: [{ id, label, count? }]
export function Tabs({ tabs, active, onChange, label }) {
  return (
    <div className="flex w-fit max-w-full items-center gap-1 overflow-x-auto rounded-lg border border-dark-700 bg-dark-900 p-1" role="tablist" aria-label={label}>
      {tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={active === t.id} onClick={() => onChange(t.id)}
          className={`tab-toggle whitespace-nowrap ${active === t.id ? 'active' : ''}`}>
          {t.label}
          {t.count != null && <span className={`ml-1 rounded px-1.5 text-[11px] tabular-nums ${active === t.id ? 'bg-eagle-500/15 text-eagle-400' : 'bg-dark-700/60 text-dark-400'}`}>{t.count}</span>}
        </button>
      ))}
    </div>
  )
}

// ── Summary tile; clickable when onClick is given ─────────────────
const TONES = {
  default: 'text-dark-50',
  danger:  'text-red-400',
  warning: 'text-amber-400',
  good:    'text-accent-green',
  muted:   'text-dark-300',
}

// large: a page's headline tiles (SBOM, Threat Intelligence, Compliance): the title one size up and in strong text, and
// the figure at the Dashboard cards' size (text-3xl)
export function StatTile({ label, value, sub, tone = 'default', icon: Icon, onClick, title, large = false }) {
  const body = (
    <>
      <div className="mb-3 flex items-center justify-between gap-2">
        <span className={large ? 'text-base font-semibold text-dark-50' : 'text-xs font-medium text-dark-400'}>{label}</span>
        {Icon && <span className="flex h-7 w-7 items-center justify-center rounded-md border border-dark-700 bg-dark-900"><Icon className={`h-3.5 w-3.5 ${tone === 'default' ? 'text-eagle-400' : TONES[tone]}`} /></span>}
      </div>
      <p className={`font-display ${large ? 'text-3xl' : 'text-[26px]'} font-semibold leading-none tabular-nums ${TONES[tone] ?? TONES.default}`}>{value}</p>
      {sub && <p className="mt-2 text-xs text-dark-400">{sub}</p>}
    </>
  )
  return onClick
    ? <button type="button" onClick={onClick} title={title} className="stat-card w-full text-left">{body}</button>
    : <div className="stat-card" title={title}>{body}</div>
}

// ── Confirm dialog ────────────────────────────────────────────────
// Portalled to <body> so a transformed parent (the side panel's slide-in) cannot trap it. The
// cancel button takes focus first; Tab stays inside the dialog; Esc and the backdrop cancel. Esc
// is caught before a surrounding side panel's own Esc handler sees it.
export function ConfirmDialog({ title, children, confirmLabel, cancelLabel = 'Cancel', onConfirm, onCancel, danger = false, confirmDisabled = false }) {
  const boxRef = useRef(null)
  const cancelRef = useRef(null)
  const onCancelRef = useRef(onCancel)
  onCancelRef.current = onCancel
  useEffect(() => {
    const before = document.activeElement
    cancelRef.current?.focus()
    const onKey = (e) => {
      if (e.key === 'Escape') {
        e.stopPropagation()
        onCancelRef.current()
        return
      }
      if (e.key !== 'Tab') return
      const items = [...(boxRef.current?.querySelectorAll('button:not([disabled]), input:not([disabled]):not([readonly])') || [])]
      if (!items.length) return
      const i = items.indexOf(document.activeElement)
      e.preventDefault()
      e.stopPropagation()
      const next = e.shiftKey ? (i <= 0 ? items.length - 1 : i - 1) : (i === -1 || i === items.length - 1 ? 0 : i + 1)
      items[next].focus()
    }
    window.addEventListener('keydown', onKey, true)
    return () => {
      window.removeEventListener('keydown', onKey, true)
      if (before && typeof before.focus === 'function' && document.contains(before)) before.focus()
    }
  }, [])
  return createPortal(
    <div className="fixed inset-0 z-[70] flex items-center justify-center bg-dark-950/70 p-4 animate-[palette-fade_160ms_ease-out]"
      onClick={(e) => { e.stopPropagation(); onCancel() }}>
      <div ref={boxRef} role="alertdialog" aria-modal="true" aria-labelledby="confirm-dialog-title" aria-describedby="confirm-dialog-body"
        className="glass-card w-full max-w-md bg-dark-800 p-5 animate-[palette-rise_220ms_cubic-bezier(0.16,1,0.3,1)]"
        onClick={(e) => e.stopPropagation()}>
        <div className="flex items-start gap-3">
          <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-amber-500/10">
            <AlertTriangle className="h-4 w-4 text-amber-400" />
          </span>
          <div className="min-w-0">
            <h3 id="confirm-dialog-title" className="font-semibold text-dark-50">{title}</h3>
            {children && <div id="confirm-dialog-body" className="mt-1 text-sm text-dark-300">{children}</div>}
          </div>
        </div>
        <div className="mt-5 flex justify-end gap-2">
          <button ref={cancelRef} type="button" onClick={onCancel} className="btn-secondary text-sm py-1.5">{cancelLabel}</button>
          <button type="button" onClick={onConfirm} disabled={confirmDisabled}
            className={danger
              ? 'rounded-lg border border-red-500/40 bg-red-500/15 px-3 py-1.5 text-sm font-medium text-red-300 transition-colors hover:bg-red-500/25 disabled:opacity-50'
              : 'btn-primary text-sm py-1.5 disabled:opacity-50'}>
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>,
    document.body,
  )
}

// ── Right-hand side panel (closes on Esc or the backdrop) ─────────
// footer: optional content pinned under the scrolling body, e.g. Save and Cancel buttons. Pass a
// function to get the panel's close request, for a Cancel button that should ask like Esc does.
// dirty: while true, Esc, the backdrop, the close button and that close request first ask
// "Discard unsaved changes?". Closing by calling onClose yourself (after a save) never asks.
export function SidePanel({ title, subtitle, onClose, children, footer, dirty = false, width = 'sm:w-[560px]' }) {
  const [asking, setAsking] = useState(false)
  const stateRef = useRef({ dirty, onClose })
  stateRef.current = { dirty, onClose }
  const requestClose = useCallback(() => {
    if (stateRef.current.dirty) setAsking(true)
    else stateRef.current.onClose()
  }, [])
  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') requestClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [requestClose])
  const footerContent = typeof footer === 'function' ? footer(requestClose) : footer
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-dark-950/70 animate-[palette-fade_160ms_ease-out]" onClick={requestClose}>
      <aside role="dialog" aria-modal="true" aria-label={typeof title === 'string' ? title : undefined}
        className={`flex h-full w-full flex-col border-l border-dark-700 bg-dark-900 shadow-float animate-[panel-slide_260ms_cubic-bezier(0.16,1,0.3,1)] ${width}`}
        onClick={(e) => e.stopPropagation()}>
        <div className="flex items-start justify-between gap-3 border-b border-dark-700 bg-dark-800 px-5 py-4">
          <div className="min-w-0">
            <h2 className="break-words text-base font-semibold text-dark-50">{title}</h2>
            {subtitle && <div className="text-xs text-dark-400 mt-0.5">{subtitle}</div>}
          </div>
          <button type="button" onClick={requestClose} className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-dark-400 transition-colors hover:bg-dark-700/40 hover:text-dark-50" title="Close" aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 space-y-4 overflow-y-auto p-5">{children}</div>
        {footerContent && <div className="border-t border-dark-700 bg-dark-800 px-5 py-3">{footerContent}</div>}
      </aside>
      {asking && (
        <ConfirmDialog title="Discard unsaved changes?" confirmLabel="Discard" cancelLabel="Keep editing" danger
          onCancel={() => setAsking(false)}
          onConfirm={() => { setAsking(false); stateRef.current.onClose() }} />
      )}
    </div>
  )
}

// ── Row menu ("…" button with a small dropdown) ──────────────────
// items: [{ label, icon, onClick, danger?, disabled? }]; falsy items are skipped.
// The dropdown is portalled to <body> with a fixed position, so a table card's overflow (which keeps a
// wide table scrolling inside it) can never cut it off; it opens upwards when there is no room below,
// and closes on a click outside, Esc, scrolling or resizing.
const MENU_ITEM_PX = 36
export function RowMenu({ items }) {
  const [pos, setPos] = useState(null)          // null = closed; { top | bottom, right } = open
  const buttonRef = useRef(null)
  const menuRef = useRef(null)
  const shown = items.filter(Boolean)
  useEffect(() => {
    if (!pos) return undefined
    const close = () => setPos(null)
    const outside = (e) => { if (!buttonRef.current?.contains(e.target) && !menuRef.current?.contains(e.target)) close() }
    const esc = (e) => { if (e.key === 'Escape') { e.stopPropagation(); close() } }
    window.addEventListener('mousedown', outside)
    window.addEventListener('keydown', esc, true)
    window.addEventListener('scroll', close, true)
    window.addEventListener('resize', close)
    return () => {
      window.removeEventListener('mousedown', outside)
      window.removeEventListener('keydown', esc, true)
      window.removeEventListener('scroll', close, true)
      window.removeEventListener('resize', close)
    }
  }, [pos])
  if (!shown.length) return null
  const toggle = () => {
    if (pos) { setPos(null); return }
    const r = buttonRef.current.getBoundingClientRect()
    const height = shown.length * MENU_ITEM_PX + 8
    const right = Math.max(8, window.innerWidth - r.right)
    setPos(window.innerHeight - r.bottom < height + 8 && r.top > height + 8
      ? { bottom: window.innerHeight - r.top + 4, right }
      : { top: r.bottom + 4, right })
  }
  return (
    <>
      <button ref={buttonRef} type="button" onClick={toggle} className="p-1.5 rounded hover:bg-dark-700/50 text-dark-400 hover:text-dark-100" aria-label="More actions" aria-haspopup="menu" aria-expanded={!!pos}>
        <MoreHorizontal className="w-4 h-4" />
      </button>
      {pos && createPortal(
        <div ref={menuRef} role="menu" style={pos} className="fixed z-[55] w-48 rounded-lg border border-dark-700 bg-dark-850 py-1 shadow-float">
          {shown.map((it) => (
            <button key={it.label} type="button" role="menuitem" onClick={() => { setPos(null); it.onClick() }} disabled={it.disabled}
              className={`flex w-full items-center gap-2 px-3 py-2 text-left text-sm hover:bg-dark-700/50 disabled:opacity-40 ${it.danger ? 'text-red-400' : 'text-dark-200'}`}>
              <it.icon className="h-4 w-4" /> {it.label}
            </button>
          ))}
        </div>,
        document.body,
      )}
    </>
  )
}

// ── Toast ─────────────────────────────────────────────────────────
export function useToast() {
  const [toast, setToast] = useState(null)
  const show = useCallback((msg, type = 'success') => setToast({ msg, type, at: Date.now() }), [])
  useEffect(() => {
    if (!toast) return undefined
    const t = setTimeout(() => setToast(null), 4500)
    return () => clearTimeout(t)
  }, [toast])
  return { toast, show }
}

export function Toast({ toast }) {
  if (!toast) return null
  const style = toast.type === 'success' ? 'text-emerald-400'
    : toast.type === 'info' ? 'text-eagle-400'
    : 'text-red-400'
  const Icon = toast.type === 'success' ? CheckCircle2 : toast.type === 'info' ? Info : AlertTriangle
  return (
    <div role="status" className="fixed right-4 top-4 z-[60] flex max-w-md items-start gap-2.5 rounded-lg border border-dark-700 bg-dark-800 px-4 py-3 text-sm font-medium text-dark-100 shadow-float animate-[palette-rise_220ms_cubic-bezier(0.16,1,0.3,1)]">
      <Icon className={`mt-0.5 h-4 w-4 flex-shrink-0 ${style}`} />
      {toast.msg}
    </div>
  )
}

export function Spinner({ className = 'py-16' }) {
  return (
    <div className={`flex justify-center ${className}`} role="status" aria-label="Loading">
      <span className="trace-loader" />
    </div>
  )
}

export function Pager({ page, totalPages, onChange }) {
  if (totalPages <= 1) return null
  return (
    <div className="flex items-center justify-center gap-2">
      <button onClick={() => onChange(Math.max(1, page - 1))} disabled={page === 1} className="btn-secondary px-3 py-1.5">Previous</button>
      <span className="text-sm tabular-nums text-dark-400">Page {page} of {totalPages}</span>
      <button onClick={() => onChange(Math.min(totalPages, page + 1))} disabled={page === totalPages} className="btn-secondary px-3 py-1.5">Next</button>
    </div>
  )
}

/** "3 h ago" style, or the fallback for no value. */
export function ago(ts, fallback = '—') {
  if (!ts) return fallback
  const sec = Math.floor((Date.now() - new Date(ts).getTime()) / 1000)
  if (Number.isNaN(sec)) return fallback
  if (sec < 60) return 'just now'
  if (sec < 3600) return `${Math.floor(sec / 60)} min ago`
  if (sec < 86400) return `${Math.floor(sec / 3600)} h ago`
  return `${Math.floor(sec / 86400)} d ago`
}
