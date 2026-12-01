import { useState, useRef, useEffect, useCallback, useId } from 'react'
import { createPortal } from 'react-dom'
import client from '../../api/client'
import { IMPORTANCE, importanceLevel } from '../../utils/importance'

// Importance badge + breakdown tooltip (Inventory list and asset page). Importance is the on-screen
// name of criticality (utils/importance.js): a level, never the 1-10 number. The breakdown, fetched
// lazily from GET /assets/:id/score (cached after first open), explains the level in words, each reason
// with where it came from, plus how sure it is; a level set by hand says who set it and why. The tooltip
// renders in a portal so the table's overflow / page edges never clip it, and flips above/below.

const CONFIDENCE = { high: 'High confidence: its type is confirmed', medium: 'Medium confidence: its type is inferred from scans', low: 'Low confidence: some facts are not known yet' }
const TIP_W = 288

export default function CriticalityBadge({ score, assetId, overridden = false }) {
  const level = importanceLevel(score)
  const { label, cls } = IMPORTANCE[level]
  const [open, setOpen] = useState(false)
  const [pos, setPos] = useState(null)
  const [tip, setTip] = useState(null)
  const [loading, setLoading] = useState(false)
  const anchorRef = useRef(null)
  const tipId = useId()

  const fetchBreakdown = useCallback(async () => {
    if (tip || !assetId) return
    setLoading(true)
    try { const res = await client.get(`/assets/${assetId}/score`); setTip(res.data) }
    catch { /* silent */ } finally { setLoading(false) }
  }, [tip, assetId])

  const place = useCallback(() => {
    const el = anchorRef.current
    if (!el) return
    const r = el.getBoundingClientRect()
    const m = 8
    const left = Math.min(Math.max(m, r.left), window.innerWidth - TIP_W - m)
    const estH = 210
    const above = r.top - m - estH > 0            // enough room above? else drop below
    setPos({ left, top: above ? r.top - m : r.bottom + m, above })
  }, [])

  const show = useCallback(() => { place(); setOpen(true); fetchBreakdown() }, [place, fetchBreakdown])
  const hide = useCallback(() => setOpen(false), [])

  useEffect(() => {
    if (!open) return
    const onMove = () => place()
    const onKey = (e) => { if (e.key === 'Escape') setOpen(false) }
    window.addEventListener('scroll', onMove, true)
    window.addEventListener('resize', onMove)
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('scroll', onMove, true)
      window.removeEventListener('resize', onMove)
      window.removeEventListener('keydown', onKey)
    }
  }, [open, place])

  const override = tip?.override
  const pending = tip && !override && tip.level && tip.level !== level
  const reasons = (tip?.details ?? []).filter((d) => d.points !== 0 || /not counted|at most/.test(d.label))
  const manual = override || overridden

  return (
    <>
      <span
        ref={anchorRef}
        tabIndex={0}
        role="button"
        aria-label={`Importance ${label}${manual ? ', set by hand' : ''}. Show why.`}
        aria-describedby={open ? tipId : undefined}
        className={`inline-block text-xs px-2 py-0.5 rounded-md border font-medium cursor-default select-none outline-none focus-visible:ring-2 focus-visible:ring-eagle-500 ${cls}`}
        onMouseEnter={show}
        onMouseLeave={hide}
        onFocus={show}
        onBlur={hide}
        onClick={() => (open ? hide() : show())}
      >
        {label}{manual && <span className="opacity-70"> · by hand</span>}
      </span>

      {open && pos && createPortal(
        <div
          id={tipId}
          role="tooltip"
          style={{ position: 'fixed', left: pos.left, top: pos.top, width: TIP_W, transform: pos.above ? 'translateY(-100%)' : 'none', zIndex: 1000, pointerEvents: 'none' }}
        >
          <div className="bg-dark-900 border border-dark-600 rounded-xl p-3 shadow-float text-xs space-y-2 text-dark-200">
            <p className="font-semibold text-dark-100">Importance: {label}</p>
            {loading && <p className="text-dark-300">Loading…</p>}
            {override && (
              <p className="text-dark-200 leading-relaxed">
                Set by hand{override.by ? ` by ${override.by}` : ''}{override.reason ? `: "${override.reason}"` : ''}.
                {tip.level && ` Automatically it would be ${IMPORTANCE[tip.level].label}.`}
              </p>
            )}
            {pending && (
              <p className="text-dark-300 leading-relaxed">
                Its facts now give {IMPORTANCE[tip.level].label}: the level changes at the next scan or inventory, or overnight.
              </p>
            )}
            {tip && reasons.length > 0 && (
              <ul className="text-dark-300 space-y-0.5">
                {reasons.map((d, i) => (
                  <li key={i} className={d.points < 0 ? 'text-green-400' : ''}>· {d.points < 0 ? 'Lowers it: ' : ''}{d.label}</li>
                ))}
              </ul>
            )}
            {tip?.unknowns?.length > 0 && <p className="text-dark-400">Not known yet: {tip.unknowns.join('; ')}</p>}
            {tip?.confidence && !override && <p className="text-dark-400">{CONFIDENCE[tip.confidence]}</p>}
            <p className="text-dark-400 border-t border-dark-700 pt-1.5">
              {override ? 'Kept as set until someone gives it back to the automatic level.' : 'Worked out from the asset\'s own facts; it updates on every scan, inventory and edit.'}
            </p>
          </div>
        </div>,
        document.body,
      )}
    </>
  )
}
