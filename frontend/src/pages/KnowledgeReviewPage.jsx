// Knowledge review (Plan B, docs/superpowers/specs/2027-01-01-learning-knowledge-design.md), for the platform
// superadmin: drafts written from official pages wait here, and reach the chatbot only when approved. Also what the
// chatbot could not answer, the thumbs up and down, and whether newer MITRE ATT&CK or CWE releases are out.
import { useCallback, useEffect, useState } from 'react'
import { BookOpen, Check, ExternalLink, RefreshCw, Sparkles, ThumbsDown, ThumbsUp, X } from 'lucide-react'
import client from '../api/client'
import { Spinner, Toast, useToast } from '../components/common/PageParts'
import { safeSourceUrl } from '../utils/chatAnswer'
import { draftEdits } from '../utils/knowledgeReview'

const errText = (err, fallback) => err?.response?.data?.detail ?? (typeof err?.response?.data?.error === 'string' ? err.response.data.error : null) ?? fallback

function DraftCard({ draft, onDone, show }) {
  const [form, setForm] = useState({ title: draft.title, tags: (draft.tags ?? []).join(', '), guidance: draft.guidance })
  const [rejecting, setRejecting] = useState(false)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const url = safeSourceUrl(draft.source_url)
  const act = async (path, body, done) => {
    setBusy(true)
    try {
      await client.post(`/knowledge/drafts/${encodeURIComponent(draft.draft_id)}/${path}`, body)
      show(done)
      onDone()
    } catch (err) {
      show(errText(err, 'That did not work.'), 'error')
    } finally {
      setBusy(false)
    }
  }
  return (
    <li className="glass-card p-4 space-y-3">
      <p className="text-xs text-dark-400">
        Asked as: <span className="text-dark-200">“{draft.phrase}”</span> · from{' '}
        {url
          ? <a href={url} target="_blank" rel="noopener noreferrer" className="text-eagle-400 hover:underline inline-flex items-center gap-1">{draft.source_name}<ExternalLink className="w-3 h-3" aria-hidden="true" /></a>
          : draft.source_name}
      </p>
      <label className="block text-xs text-dark-400">Title
        <input className="input-field w-full text-sm mt-1" value={form.title} maxLength={120} onChange={(e) => setForm({ ...form, title: e.target.value })} />
      </label>
      <label className="block text-xs text-dark-400">Tags (comma separated)
        <input className="input-field w-full text-sm mt-1" value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} />
      </label>
      <label className="block text-xs text-dark-400">Guidance ({form.guidance.length}/900)
        <textarea className="input-field w-full text-sm mt-1 min-h-[7rem]" value={form.guidance} onChange={(e) => setForm({ ...form, guidance: e.target.value })} />
      </label>
      {rejecting
        ? (
          <div className="flex flex-wrap items-center gap-2">
            <input className="input-field flex-1 min-w-[12rem] text-sm" placeholder="Why is it rejected?" value={reason} maxLength={300} onChange={(e) => setReason(e.target.value)} autoFocus />
            <button type="button" disabled={busy || reason.trim().length < 3} onClick={() => act('reject', { reason: reason.trim() }, 'Draft rejected.')} className="btn-secondary text-xs py-1.5">Reject</button>
            <button type="button" disabled={busy} onClick={() => setRejecting(false)} className="btn-secondary text-xs py-1.5">Cancel</button>
          </div>
        )
        : (
          <div className="flex gap-2">
            <button type="button" disabled={busy} onClick={() => act('approve', draftEdits(draft, form), 'Approved: the chatbot now uses it.')} className="btn-primary flex items-center gap-1 text-xs py-1.5">
              <Check className="w-3.5 h-3.5" aria-hidden="true" />Approve
            </button>
            <button type="button" disabled={busy} onClick={() => setRejecting(true)} className="btn-secondary flex items-center gap-1 text-xs py-1.5">
              <X className="w-3.5 h-3.5" aria-hidden="true" />Reject
            </button>
          </div>
        )}
    </li>
  )
}

function Releases({ releases, onCheck, checking }) {
  const b = releases?.bundled ?? {}
  const line = (name, latest, bundled, newer) => (
    <li>
      {name}: using {bundled}
      {latest ? (newer ? <span className="text-accent-amber"> · newer release {latest} is out: update the bundled copy</span> : <span className="text-dark-500"> · up to date</span>) : <span className="text-dark-500"> · not checked yet</span>}
    </li>
  )
  return (
    <section className="glass-card p-4 space-y-2">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-dark-100">Official data releases</h2>
        <button type="button" onClick={onCheck} disabled={checking} className="btn-secondary flex items-center gap-1 text-xs py-1.5">
          <RefreshCw className={`w-3.5 h-3.5 ${checking ? 'animate-spin' : ''}`} aria-hidden="true" />Check for new releases
        </button>
      </div>
      <ul className="text-sm text-dark-300 space-y-1">
        {line('MITRE ATT&CK', releases?.attack, b.attack, releases?.newer?.attack)}
        {line('MITRE CWE', releases?.cwe, b.cwe, releases?.newer?.cwe)}
      </ul>
      {releases?.checked_at && <p className="text-[11px] text-dark-500">Checked {new Date(releases.checked_at).toLocaleString()}</p>}
    </section>
  )
}

export default function KnowledgeReviewPage() {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [drafting, setDrafting] = useState(false)
  const [checking, setChecking] = useState(false)
  const { toast, show } = useToast()

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setData((await client.get('/knowledge/review')).data)
    } catch (err) {
      show(errText(err, 'Could not load the review.'), 'error')
    } finally {
      setLoading(false)
    }
  }, [show])
  useEffect(() => { load() }, [load])

  const draftNow = async () => {
    setDrafting(true)
    try {
      const r = (await client.post('/knowledge/drafts/generate')).data
      show(`${r.drafted} draft(s) written${r.skipped?.length ? `, ${r.skipped.length} skipped` : ''}.`, r.drafted ? 'success' : 'info')
      await load()
    } catch (err) {
      show(errText(err, 'Drafting failed.'), 'error')
    } finally {
      setDrafting(false)
    }
  }
  const checkReleases = async () => {
    setChecking(true)
    try {
      const r = (await client.post('/knowledge/releases/check')).data
      setData((d) => ({ ...d, releases: r }))
    } catch (err) {
      show(errText(err, 'The check failed.'), 'error')
    } finally {
      setChecking(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="page-title flex items-center gap-2"><BookOpen className="w-6 h-6" aria-hidden="true" />Knowledge review</h1>
          <p className="text-dark-400 text-sm mt-1">Drafts written from official pages. The chatbot uses one only after you approve it.</p>
        </div>
        <div className="flex gap-2">
          <button type="button" onClick={load} disabled={loading} className="btn-secondary flex items-center gap-2 text-sm">
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />Refresh
          </button>
          <button type="button" onClick={draftNow} disabled={drafting} className="btn-primary flex items-center gap-2 text-sm">
            <Sparkles className="w-4 h-4" aria-hidden="true" />{drafting ? 'Drafting…' : 'Draft from gaps now'}
          </button>
        </div>
      </div>
      <Toast toast={toast} />
      {loading && !data ? <Spinner /> : data && (
        <>
          <section className="space-y-3">
            <h2 className="text-sm font-semibold text-dark-100">Drafts waiting ({data.drafts.length})</h2>
            {data.drafts.length === 0
              ? <p className="text-sm text-dark-500">No drafts waiting. Drafts are written on Mondays from the questions below, or when you press “Draft from gaps now”.</p>
              : <ul className="space-y-3">{data.drafts.map((d) => <DraftCard key={d.draft_id} draft={d} onDone={load} show={show} />)}</ul>}
          </section>

          <div className="grid gap-4 lg:grid-cols-2">
            <section className="glass-card p-4 space-y-2">
              <h2 className="text-sm font-semibold text-dark-100">Questions the knowledge base could not answer (last 90 days)</h2>
              {data.gaps.length === 0
                ? <p className="text-sm text-dark-500">None yet.</p>
                : (
                  <ul className="text-sm text-dark-300 divide-y divide-dark-700/50">
                    {data.gaps.map((g) => (
                      <li key={g.phrase} className="flex items-center justify-between gap-2 py-1.5">
                        <span className="truncate">{g.phrase}</span>
                        <span className="text-xs text-dark-500 flex-shrink-0">asked {g.count}×</span>
                      </li>
                    ))}
                  </ul>
                )}
            </section>
            <section className="glass-card p-4 space-y-2">
              <h2 className="text-sm font-semibold text-dark-100">Answer ratings</h2>
              <p className="text-sm text-dark-300 flex items-center gap-4">
                <span className="flex items-center gap-1"><ThumbsUp className="w-4 h-4 text-emerald-400" aria-hidden="true" />{data.feedback.totals.up} helpful</span>
                <span className="flex items-center gap-1"><ThumbsDown className="w-4 h-4 text-red-400" aria-hidden="true" />{data.feedback.totals.down} not helpful</span>
              </p>
              {data.feedback.refs.length > 0 && (
                <ul className="text-xs text-dark-400 space-y-1">
                  {data.feedback.refs.map((r) => <li key={r.key}>{r.key}: {r.up} up, {r.down} down</li>)}
                </ul>
              )}
            </section>
          </div>

          <Releases releases={data.releases} onCheck={checkReleases} checking={checking} />
        </>
      )}
    </div>
  )
}
