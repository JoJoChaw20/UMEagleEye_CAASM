// The PDPA tab's own pieces (backend routes/frameworks.ts): the systems to review for personal data
// (UMEagleEye suggests, a person marks: PUT /assets/:id/personal-data) and the DPO record (s.12A), both shown
// inside the row's side panel on the Frameworks page.
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import client from '../../api/client'
import { Spinner } from '../common/PageParts'
import { Badge } from '../threatintel/tiParts'

export const PERSONAL_DATA = {
  none:      { label: 'No personal data', cls: 'border-dark-600 bg-dark-700/60 text-dark-300' },
  personal:  { label: 'Personal data', cls: 'border-sky-500/40 bg-sky-500/10 text-sky-300' },
  sensitive: { label: 'Sensitive personal data', cls: 'border-amber-500/40 bg-amber-500/10 text-amber-300' },
}
const errText = (err, fallback) => err?.response?.data?.detail || fallback

/** Mark one asset: none / personal / sensitive (or unmark). Returns the saved value. */
export async function markPersonalData(assetId, value) {
  const { data } = await client.put(`/assets/${assetId}/personal-data`, { value })
  return data.personal_data
}

/** Three buttons: what a person decides about one asset. */
export function PersonalDataButtons({ value, onPick, busy }) {
  return (
    <div className="flex flex-wrap gap-1">
      {Object.entries(PERSONAL_DATA).map(([k, v]) => (
        <button key={k} type="button" disabled={busy} onClick={() => onPick(value === k ? null : k)} aria-pressed={value === k}
          className={`rounded border px-2 py-0.5 text-[11px] font-medium transition disabled:opacity-50 ${value === k ? v.cls : 'border-dark-600 text-dark-300 hover:bg-dark-700/50'}`}>
          {v.label}
        </button>
      ))}
    </div>
  )
}

export function PersonalDataReview({ canEdit, onChanged }) {
  const [data, setData] = useState(null)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const load = useCallback(() => client.get('/frameworks/pdpa/systems').then(({ data: d }) => setData(d)).catch((err) => setError(errText(err, 'Could not load the systems'))), [])
  useEffect(() => { load() }, [load])

  const pick = async (a, value) => {
    setBusy(a.asset_id); setError('')
    try { await markPersonalData(a.asset_id, value); await load(); onChanged?.() } catch (err) { setError(errText(err, 'Could not save')) }
    setBusy('')
  }

  if (!data) return error ? <p className="text-sm text-red-300">{error}</p> : <Spinner className="py-6" />
  const row = (a, withReasons) => (
    <li key={a.asset_id} className="rounded-lg border border-dark-700 bg-dark-900/40 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link to={`/inventory/${a.asset_id}`} className="text-sm font-medium text-dark-100 hover:text-eagle-400">{a.hostname || a.ip}</Link>
        {a.personal_data && <Badge cls={PERSONAL_DATA[a.personal_data].cls}>{PERSONAL_DATA[a.personal_data].label}</Badge>}
      </div>
      {withReasons && <ul className="mt-1 list-disc pl-4 text-xs text-dark-400">{a.reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
      {canEdit && <div className="mt-2"><PersonalDataButtons value={a.personal_data} busy={busy === a.asset_id} onPick={(v) => pick(a, v)} /></div>}
    </li>
  )
  return (
    <div className="space-y-4">
      {error && <p className="text-sm text-red-300">{error}</p>}
      <section>
        <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-dark-400">Suggested by UMEagleEye ({data.suggestions.length})</h3>
        <p className="mb-2 text-xs text-dark-400">From what scans and agents see: databases, mail, file servers, storage boxes and telling names. A suggestion is only a pointer: you decide.{!canEdit && ' Marking needs the Edit assets action.'}</p>
        {data.suggestions.length ? <ul className="space-y-2">{data.suggestions.map((a) => row(a, true))}</ul> : <p className="text-sm text-dark-400">Nothing waiting for review.</p>}
      </section>
      <section>
        <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-dark-400">Marked ({data.marked.length})</h3>
        {data.marked.length ? <ul className="space-y-2">{data.marked.map((a) => row(a, false))}</ul>
          : <p className="text-sm text-dark-400">No system marked yet. Any asset can also be marked on its own page.</p>}
      </section>
    </div>
  )
}

export function DpoRecord({ canEdit, onSaved }) {
  const [dpo, setDpo] = useState(undefined)
  const [form, setForm] = useState(null)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  useEffect(() => { client.get('/frameworks/pdpa/dpo').then(({ data }) => setDpo(data.dpo)).catch(() => setDpo(null)) }, [])

  const start = () => setForm(dpo?.status === 'not_required'
    ? { status: 'not_required', name: '', email: '', registered_on: '', reason: dpo.reason }
    : { status: 'appointed', name: dpo?.name ?? '', email: dpo?.email ?? '', registered_on: dpo?.registered_on ?? '', reason: '' })
  const save = async (e) => {
    e.preventDefault(); setSaving(true); setError('')
    try {
      const body = form.status === 'appointed'
        ? { status: 'appointed', name: form.name, email: form.email, registered_on: form.registered_on || null }
        : { status: 'not_required', reason: form.reason }
      const { data } = await client.put('/frameworks/pdpa/dpo', body)
      setDpo(data.dpo); setForm(null); onSaved?.()
    } catch (err) { setError(errText(err, 'Could not save')) }
    setSaving(false)
  }

  if (dpo === undefined) return <Spinner className="py-6" />
  if (form) {
    const set = (k) => (e) => setForm({ ...form, [k]: e.target.value })
    return (
      <form onSubmit={save} className="space-y-3 text-sm">
        <fieldset className="flex flex-wrap gap-4">
          {[['appointed', 'A DPO is appointed'], ['not_required', 'Not required']].map(([v, label]) => (
            <label key={v} className="inline-flex items-center gap-2 text-dark-200">
              <input type="radio" name="dpo-status" checked={form.status === v} onChange={() => setForm({ ...form, status: v })} />{label}
            </label>
          ))}
        </fieldset>
        {form.status === 'appointed' ? (
          <>
            <label className="block"><span className="text-xs text-dark-400">Name</span><input className="input-field mt-1 w-full" required maxLength={120} value={form.name} onChange={set('name')} /></label>
            <label className="block"><span className="text-xs text-dark-400">Business email</span><input type="email" className="input-field mt-1 w-full" required maxLength={200} value={form.email} onChange={set('email')} /></label>
            <label className="block"><span className="text-xs text-dark-400">Registered with the Commissioner on (within 21 days of appointment)</span><input type="date" className="input-field mt-1 w-full" value={form.registered_on} onChange={set('registered_on')} /></label>
          </>
        ) : (
          <label className="block"><span className="text-xs text-dark-400">Why a DPO is not required (for example: personal data of fewer than 20,000 people, no sensitive or financial data of more than 10,000, no regular and systematic monitoring)</span>
            <textarea className="input-field mt-1 w-full" rows={3} required minLength={3} maxLength={1000} value={form.reason} onChange={set('reason')} /></label>
        )}
        {error && <p className="text-red-300">{error}</p>}
        <div className="flex gap-2">
          <button type="submit" disabled={saving} className="btn-primary text-sm disabled:opacity-50">{saving ? 'Saving…' : 'Save'}</button>
          <button type="button" onClick={() => setForm(null)} className="btn-secondary text-sm">Cancel</button>
        </div>
      </form>
    )
  }
  return (
    <div className="space-y-2 text-sm">
      {!dpo ? <p className="text-dark-300">No DPO recorded.</p>
        : dpo.status === 'appointed'
          ? <p className="text-dark-100">{dpo.name} · {dpo.email}<br /><span className="text-dark-400">{dpo.registered_on ? `Registered with the Commissioner on ${dpo.registered_on}` : 'Registration date not recorded'}</span></p>
          : <p className="text-dark-100">Recorded as not required<br /><span className="text-dark-400">{dpo.reason}</span></p>}
      {canEdit ? <button type="button" onClick={start} className="btn-secondary text-sm">{dpo ? 'Change' : 'Record the DPO'}</button>
        : <p className="text-xs text-dark-500">Only the Tenant Superadmin records the DPO.</p>}
    </div>
  )
}
