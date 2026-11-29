// The PDPA breach register (backend routes/breaches.ts, lib/breach.ts): every personal data breach, notified or
// not, with the minimum contents of the Commissioner's guideline (para 14) and the notice deadlines. Built like
// the other lists: one filter bar, one table, the entry in the side panel (asks before discarding changes).
// UMEagleEye records what a person decides; it never decides a breach happened.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Download, FileWarning, Plus, Trash2 } from 'lucide-react'
import client from '../../api/client'
import { ConfirmDialog, SidePanel, Spinner, Toast, useToast } from '../common/PageParts'
import { EmptyState, FilterBar, FilterChip, ListTotal } from '../common/ListParts'
import { Badge, day } from '../threatintel/tiParts'

const errText = (err, fallback) => err?.response?.data?.detail || fallback
const STATE = {
  overdue:         { label: 'Overdue', cls: 'border-red-500/40 bg-red-500/10 text-red-300' },
  due:             { label: 'Due', cls: 'border-amber-500/40 bg-amber-500/10 text-amber-300' },
  waiting:         { label: 'After the Commissioner', cls: 'border-dark-600 bg-dark-700/60 text-dark-300' },
  done:            { label: 'Sent', cls: 'border-green-500/40 bg-green-500/10 text-green-300' },
  reason_recorded: { label: 'Not sent: reason recorded', cls: 'border-dark-600 bg-dark-700/60 text-dark-300' },
  not_required:    { label: 'Not required', cls: 'border-dark-600 bg-dark-700/60 text-dark-400' },
}
const when = (ts) => (ts ? new Date(ts).toLocaleString([], { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—')
/** ISO time <-> the browser's datetime-local value, in the viewer's own time zone */
const toLocal = (iso) => {
  if (!iso) return ''
  const d = new Date(iso)
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
}
const fromLocal = (v) => (v ? new Date(v).toISOString() : null)

const EMPTY = {
  title: '', aware_at: '', occurred_at: '', data_types: '', sensitive: false, people_affected: '', records_affected: '',
  system_involved: '', root_cause: '', consequences: '', chronology: '', containment: '', harm_criteria: [],
  commissioner_notified_at: '', commissioner_ref: '', subjects_notified_at: '', no_notice_reason: '', event_id: null, asset_id: null,
}
const formOf = (e) => ({
  ...EMPTY, ...Object.fromEntries(Object.keys(EMPTY).map((k) => [k, e[k] ?? EMPTY[k]])),
  aware_at: toLocal(e.aware_at), occurred_at: toLocal(e.occurred_at),
  commissioner_notified_at: toLocal(e.commissioner_notified_at), subjects_notified_at: toLocal(e.subjects_notified_at),
  people_affected: e.people_affected ?? '', records_affected: e.records_affected ?? '',
})

/** What the guideline asks for this entry, as the form is filled in (the server's deadlines are the record). */
function NoticeHelper({ f, criteria }) {
  const keys = new Set(f.harm_criteria)
  if (f.sensitive) keys.add('sensitive')
  if (Number(f.people_affected) > 1000) keys.add('scale')
  const commissioner = keys.size > 0
  const people = [...keys].some((k) => k !== 'scale')
  const due = f.aware_at ? new Date(new Date(f.aware_at).getTime() + 72 * 3600000) : null
  return (
    <div className="rounded-lg border border-dark-700 bg-dark-900/40 p-3 text-xs text-dark-300">
      {!commissioner ? 'No significant-harm criterion applies: no notice is required. The entry is still kept in the register.' : (
        <ul className="list-disc space-y-1 pl-4">
          <li><b className="text-dark-100">Commissioner:</b> as soon as practicable and no later than 72 hours from when you became aware{due ? `, by ${when(due)}` : ''}. Online at pdp.gov.my or by email to the Commissioner.</li>
          <li><b className="text-dark-100">People affected:</b> {people ? 'without unnecessary delay, no later than 7 days after the Commissioner notice.' : 'not required for scale alone (more than 1,000 people).'}</li>
          <li>Applies: {[...keys].map((k) => criteria.find((c) => c.key === k)?.label ?? k).join('; ')}.</li>
        </ul>
      )}
    </div>
  )
}

function EntryPanel({ entry, criteria, canEdit, onClose, onSaved, showToast }) {
  const isNew = !entry.breach_id
  const [f, setF] = useState(() => formOf(entry))
  const [initial] = useState(() => JSON.stringify(formOf(entry)))
  const [saving, setSaving] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [error, setError] = useState('')
  const dirty = JSON.stringify(f) !== initial
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value })
  const toggle = (k) => setF({ ...f, harm_criteria: f.harm_criteria.includes(k) ? f.harm_criteria.filter((x) => x !== k) : [...f.harm_criteria, k] })

  const save = async (e) => {
    e.preventDefault(); setSaving(true); setError('')
    const num = (v) => (v === '' || v == null ? null : Number(v))
    const body = {
      ...f, aware_at: fromLocal(f.aware_at), occurred_at: fromLocal(f.occurred_at),
      commissioner_notified_at: fromLocal(f.commissioner_notified_at), subjects_notified_at: fromLocal(f.subjects_notified_at),
      people_affected: num(f.people_affected), records_affected: num(f.records_affected),
    }
    try {
      if (isNew) await client.post('/breaches', body); else await client.patch(`/breaches/${entry.breach_id}`, body)
      showToast(isNew ? 'Added to the breach register.' : 'Entry saved.'); onSaved()
    } catch (err) { setError(errText(err, 'Could not save')) }
    setSaving(false)
  }
  const remove = async () => {
    try { await client.delete(`/breaches/${entry.breach_id}`); showToast('Entry deleted.'); onSaved() } catch (err) { setError(errText(err, 'Could not delete')) }
    setConfirmDelete(false)
  }

  const field = (k, label, props = {}) => (
    <label className="block"><span className="text-xs text-dark-400">{label}</span>
      <input className="input-field mt-1 w-full" value={f[k]} onChange={set(k)} disabled={!canEdit} {...props} /></label>
  )
  const area = (k, label, rows = 2) => (
    <label className="block"><span className="text-xs text-dark-400">{label}</span>
      <textarea className="input-field mt-1 w-full" rows={rows} value={f[k]} onChange={set(k)} disabled={!canEdit} /></label>
  )
  return (
    <SidePanel title={isNew ? 'New breach register entry' : f.title} subtitle={isNew ? 'PDPA s.12B · Guideline on Data Breach Notification' : `Kept until ${day(entry.deadlines?.keep_until)}`}
      onClose={onClose} dirty={canEdit && dirty} width="sm:w-[640px]"
      footer={canEdit && (
        <div className="flex w-full items-center justify-between gap-2">
          {!isNew && entry.may_delete
            ? <button type="button" onClick={() => setConfirmDelete(true)} className="btn-secondary inline-flex items-center gap-1.5 text-sm text-red-300"><Trash2 className="h-4 w-4" />Delete</button>
            : <span className="text-[11px] text-dark-500">{isNew ? '' : 'Kept at least 2 years: it cannot be deleted before then.'}</span>}
          <button type="submit" form="breach-form" disabled={saving || (!isNew && !dirty)} className="btn-primary text-sm disabled:opacity-50">{saving ? 'Saving…' : isNew ? 'Add to the register' : 'Save'}</button>
        </div>
      )}>
      <form id="breach-form" onSubmit={save} className="space-y-4 text-sm">
        {entry.event_id && <p className="text-xs text-dark-400">From an alert: <Link className="text-eagle-400 hover:underline" to={`/alerts?event=${entry.event_id}`}>open the alert</Link></p>}
        {field('title', 'What happened (short)', { required: true, minLength: 3, maxLength: 200 })}
        <div className="grid gap-3 sm:grid-cols-2">
          {field('aware_at', 'When you became aware (the 72 hours run from here)', { type: 'datetime-local', required: true })}
          {field('occurred_at', 'When it happened, if known', { type: 'datetime-local' })}
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          {field('data_types', 'Types of personal data (names, IC numbers, bank details…)', { maxLength: 1000 })}
          {field('system_involved', 'System involved', { maxLength: 500 })}
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          {field('people_affected', 'People affected (estimate)', { type: 'number', min: 0 })}
          {field('records_affected', 'Records affected (estimate)', { type: 'number', min: 0 })}
          <label className="mt-6 inline-flex items-center gap-2 text-dark-200"><input type="checkbox" checked={f.sensitive} onChange={set('sensitive')} disabled={!canEdit} />Includes sensitive data</label>
        </div>
        <fieldset>
          <legend className="text-xs text-dark-400">Significant harm: does any of these apply? (any one means the Commissioner is told)</legend>
          <div className="mt-1 space-y-1">
            {criteria.filter((c) => c.key !== 'sensitive' && c.key !== 'scale').map((c) => (
              <label key={c.key} className="flex items-start gap-2 text-dark-200">
                <input type="checkbox" className="mt-0.5" checked={f.harm_criteria.includes(c.key)} onChange={() => toggle(c.key)} disabled={!canEdit} />{c.label}
              </label>
            ))}
            <p className="text-[11px] text-dark-500">Sensitive data and more than 1,000 people count by themselves, from the fields above.</p>
          </div>
        </fieldset>
        <NoticeHelper f={f} criteria={criteria} />
        {area('root_cause', 'Root cause')}
        {area('consequences', 'Likely consequences for the people affected')}
        {area('chronology', 'Chronology of events', 3)}
        {area('containment', 'Containment and recovery')}
        <fieldset className="space-y-3 rounded-lg border border-dark-700 p-3">
          <legend className="px-1 text-xs text-dark-400">Notices</legend>
          <div className="grid gap-3 sm:grid-cols-2">
            {field('commissioner_notified_at', 'Commissioner notified on', { type: 'datetime-local' })}
            {field('commissioner_ref', 'Commissioner’s reference', { maxLength: 100 })}
          </div>
          {field('subjects_notified_at', 'People affected notified on', { type: 'datetime-local' })}
          {area('no_notice_reason', 'If a notice was not sent: why')}
        </fieldset>
        {error && <p className="text-red-300">{error}</p>}
      </form>
      {confirmDelete && (
        <ConfirmDialog title="Delete this entry?" confirmLabel="Delete" danger onConfirm={remove} onCancel={() => setConfirmDelete(false)}>
          Its 2-year retention has passed. The deletion is recorded in the audit log.
        </ConfirmDialog>
      )}
    </SidePanel>
  )
}

export default function BreachRegister({ canEdit, onChanged }) {
  const [searchParams, setSearchParams] = useSearchParams()
  const { toast, show: showToast } = useToast()
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [filter, setFilter] = useState('')
  const [open, setOpen] = useState(null)          // an entry, or {} for a new one
  const load = useCallback(() => client.get('/breaches').then(({ data: d }) => setData(d)).catch((err) => setError(errText(err, 'Could not load the register'))), [])
  useEffect(() => { load() }, [load])

  // From an alert: /frameworks?framework=breaches&event=<id> opens a new entry filled from it
  const fromEvent = searchParams.get('event')
  useEffect(() => {
    if (!fromEvent || !canEdit) return
    client.get('/breaches/prefill', { params: { event_id: fromEvent } })
      .then(({ data: p }) => setOpen({ ...p }))
      .catch((err) => showToast(errText(err, 'Could not read the alert'), 'error'))
    setSearchParams((sp) => { sp.delete('event'); return sp }, { replace: true })
  }, [fromEvent, canEdit])   // eslint-disable-line react-hooks/exhaustive-deps

  const items = data?.items ?? []
  const counts = useMemo(() => ({
    open: items.filter((i) => i.deadlines.open).length,
    overdue: items.filter((i) => i.deadlines.overdue).length,
  }), [items])
  const shown = filter === 'open' ? items.filter((i) => i.deadlines.open) : filter === 'overdue' ? items.filter((i) => i.deadlines.overdue) : items

  const exportCsv = async () => {
    try {
      const res = await client.get('/breaches/export.csv', { responseType: 'blob' })
      const url = URL.createObjectURL(res.data)
      const a = document.createElement('a')
      a.href = url; a.download = `breach-register-${new Date().toISOString().slice(0, 10)}.csv`
      document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url)
    } catch (err) { showToast(errText(err, 'Could not export'), 'error') }
  }

  if (error) return <div className="glass-card"><EmptyState icon={FileWarning} title="Could not load the register">{error}</EmptyState></div>
  if (!data) return <Spinner className="py-20" />
  return (
    <div className="space-y-3">
      <Toast toast={toast} />
      <p className="max-w-3xl text-sm text-dark-300">
        Every personal data breach goes here, notified or not, kept at least 2 years (PDPA s.12B; the Commissioner’s guideline,
        para 14). Notify the Commissioner within 72 hours of becoming aware when significant harm is likely, and the people affected within 7 days after.
      </p>
      <FilterBar>
        <FilterChip pressed={!filter} onClick={() => setFilter('')} count={items.length}>All</FilterChip>
        <FilterChip pressed={filter === 'open'} onClick={() => setFilter(filter === 'open' ? '' : 'open')} count={counts.open}>Notice due</FilterChip>
        <FilterChip pressed={filter === 'overdue'} onClick={() => setFilter(filter === 'overdue' ? '' : 'overdue')} count={counts.overdue}>Overdue</FilterChip>
        <ListTotal><b>{shown.length}</b> {shown.length === 1 ? 'entry' : 'entries'}</ListTotal>
        <div className="ml-auto flex gap-2">
          <button type="button" onClick={exportCsv} disabled={!items.length} className="btn-secondary inline-flex items-center gap-1.5 text-sm disabled:opacity-50"><Download className="h-4 w-4" />Export CSV</button>
          {canEdit && <button type="button" onClick={() => setOpen({})} className="btn-primary inline-flex items-center gap-1.5 text-sm"><Plus className="h-4 w-4" />New entry</button>}
        </div>
      </FilterBar>
      <div className="glass-card overflow-hidden">
        {shown.length === 0 ? (
          <EmptyState icon={FileWarning} title={items.length ? 'No entry with this filter' : 'No breaches recorded'} filtered={!!filter} onClear={() => setFilter('')}>
            {!items.length && 'Record a breach here, or from a possible-compromise alert ("Record in breach register").'}
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="data-table">
              <thead><tr><th>Breach</th><th>Became aware</th><th>Commissioner</th><th>People affected</th><th>Kept until</th></tr></thead>
              <tbody>
                {shown.map((i) => (
                  <tr key={i.breach_id} tabIndex={0} className="cursor-pointer hover:bg-dark-700/30" onClick={() => setOpen(i)} onKeyDown={(e) => { if (e.key === 'Enter') setOpen(i) }}>
                    <td className="min-w-[14rem]"><div className="text-sm font-medium text-dark-100">{i.title}</div>
                      <div className="text-[11px] text-dark-500">{[i.system_involved ?? i.asset_hostname, i.people_affected != null && `${i.people_affected.toLocaleString()} people`].filter(Boolean).join(' · ')}</div></td>
                    <td className="text-sm text-dark-200">{when(i.aware_at)}</td>
                    <td><Badge cls={STATE[i.deadlines.commissioner.state].cls}>{STATE[i.deadlines.commissioner.state].label}</Badge>
                      {['due', 'overdue'].includes(i.deadlines.commissioner.state) && <div className="mt-0.5 text-[11px] text-dark-500">by {when(i.deadlines.commissioner.due_at)}</div>}</td>
                    <td><Badge cls={STATE[i.deadlines.subjects.state].cls}>{STATE[i.deadlines.subjects.state].label}</Badge>
                      {['due', 'overdue'].includes(i.deadlines.subjects.state) && <div className="mt-0.5 text-[11px] text-dark-500">by {when(i.deadlines.subjects.due_at)}</div>}</td>
                    <td className="text-sm text-dark-300">{day(i.deadlines.keep_until)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {open && <EntryPanel key={open.breach_id ?? 'new'} entry={open} criteria={data.criteria} canEdit={canEdit} showToast={showToast}
        onClose={() => setOpen(null)} onSaved={() => { setOpen(null); load(); onChanged?.() }} />}
    </div>
  )
}
