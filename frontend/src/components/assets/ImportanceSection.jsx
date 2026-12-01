// Importance on the asset page (backend lib/criticalityV3.ts, GET /assets/:id/score): the level, why, in
// words with where each reason came from, how sure it is, and the optional level set by hand with a reason
// (PATCH /assets/:id importance). The 1-10 criticality number stays in every formula and is not shown.
import { useState } from 'react'
import { ShieldAlert } from 'lucide-react'
import client from '../../api/client'
import { Section, Empty } from './DetailParts'
import CriticalityBadge from '../common/CriticalityBadge'
import { IMPORTANCE, importanceLevel } from '../../utils/importance'

const SOURCE_TAG = { agent: 'agent', manual: 'a person', scan: 'scan', analyst: 'analyst', inferred: 'inferred', hostname: 'hostname' }
const CONFIDENCE = {
  high:   ['High confidence', 'text-green-400', 'its type is confirmed by its agent or a person'],
  medium: ['Medium confidence', 'text-amber-400', 'its type is inferred from scans'],
  low:    ['Low confidence', 'text-red-400', 'some facts are not known yet, or a role is only AI-inferred'],
}

function SetByHand({ asset, current, onSaved, onCancel }) {
  const [level, setLevel] = useState(current ?? importanceLevel(asset.criticalityScore))
  const [reason, setReason] = useState(asset.criticalityOverrideReason ?? '')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState(null)
  const save = async (body) => {
    setSaving(true); setError(null)
    try { await client.patch(`/assets/${asset.assetId}`, body); onSaved() }
    catch (err) { setError(err?.response?.data?.detail || 'Could not save the importance'); setSaving(false) }
  }
  return (
    <div className="mt-3 space-y-2 rounded-lg border border-dark-700/70 bg-dark-900/40 p-3">
      <div className="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Importance">
        {Object.entries(IMPORTANCE).reverse().map(([k, m]) => (
          <button key={k} type="button" role="radio" aria-checked={level === k} onClick={() => setLevel(k)}
            className={`rounded-md border px-2.5 py-1 text-xs font-medium ${level === k ? m.cls : 'border-dark-600 text-dark-300 hover:border-dark-500'}`}>{m.label}</button>
        ))}
      </div>
      <input type="text" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={300}
        placeholder="Why, e.g. Runs the payroll for every branch" className="input-field w-full text-sm" aria-label="Reason" />
      {error && <p className="text-xs text-red-400">{error}</p>}
      <div className="flex flex-wrap justify-end gap-2">
        <button type="button" onClick={onCancel} className="btn-secondary py-1 text-xs">Cancel</button>
        {current && <button type="button" disabled={saving} onClick={() => save({ importance: null })} className="btn-secondary py-1 text-xs">Back to automatic</button>}
        <button type="button" disabled={saving || reason.trim().length < 5} onClick={() => save({ importance: level, importance_reason: reason.trim() })}
          className="btn-primary py-1 text-xs">Set {IMPORTANCE[level].label}</button>
      </div>
      <p className="text-[11px] text-dark-400">For the few systems the business depends on. Kept until someone gives it back to automatic; recorded in the audit log.</p>
    </div>
  )
}

export default function ImportanceSection({ asset, score, canEdit, onChanged }) {
  const [editing, setEditing] = useState(false)
  const override = score?.override
  const reasons = (score?.details ?? []).filter((d) => d.points !== 0 || /not counted|at most/.test(d.label))
  const conf = CONFIDENCE[score?.confidence]
  return (
    <Section icon={ShieldAlert} title="Importance" right={<CriticalityBadge score={asset.criticalityScore} assetId={asset.assetId} overridden={asset.criticalityOverride != null} />}>
      {!score ? <Empty>Importance breakdown unavailable.</Empty> : (
        <>
          <p className="text-xs text-dark-400 mb-2">
            How much the business would lose if this asset were compromised, from its own facts. Weaknesses (patches,
            antivirus, encryption) are in its security checks, not here.
          </p>
          {override && (
            <p className="mb-2 rounded border border-eagle-500/30 bg-eagle-500/10 px-2 py-1.5 text-sm text-dark-100">
              Set to {IMPORTANCE[override.level].label} by hand{override.by ? ` by ${override.by}` : ''}{override.reason ? `: "${override.reason}"` : ''}.
              <span className="block text-xs text-dark-400">Automatically it would be {IMPORTANCE[score.level ?? importanceLevel(score.score)].label}, for these reasons:</span>
            </p>
          )}
          <ul className="space-y-1">
            {reasons.map((d) => (
              <li key={d.label} className="text-sm text-dark-100 flex items-start gap-2">
                <span className={`mt-0.5 ${d.points < 0 ? 'text-green-400' : 'text-eagle-400'}`}>{d.points < 0 ? '−' : '•'}</span>
                <span className="flex-1">{d.points < 0 ? `Lowers it: ${d.label}` : d.label}</span>
                <span className="text-[11px] px-1.5 py-0.5 rounded border border-dark-600 text-dark-400 whitespace-nowrap">{SOURCE_TAG[d.source] ?? d.source}</span>
              </li>
            ))}
          </ul>
          {score.unknowns?.length > 0 && <p className="mt-2 text-xs text-dark-400">Not known yet: {score.unknowns.join(', ')}.</p>}
          {conf && !override && <p className={`mt-2 text-xs ${conf[1]}`}>{conf[0]}: {conf[2]}.</p>}
          {!override && score.level && score.stored_level && score.level !== score.stored_level && (
            <p className="mt-2 text-xs text-amber-400">Its facts now give {IMPORTANCE[score.level].label}: the level changes at the next scan or inventory, or overnight.</p>
          )}
          {canEdit && !editing && (
            <button type="button" onClick={() => setEditing(true)} className="mt-3 text-xs text-eagle-400 hover:underline">
              {override ? 'Change or give back to automatic' : 'Set by hand'}
            </button>
          )}
          {canEdit && editing && (
            <SetByHand asset={asset} current={override?.level ?? null} onCancel={() => setEditing(false)}
              onSaved={() => { setEditing(false); onChanged?.() }} />
          )}
        </>
      )}
    </Section>
  )
}
