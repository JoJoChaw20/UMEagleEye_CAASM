// Knowledge review (Plan B, docs/superpowers/specs/2027-01-01-learning-knowledge-design.md), for the platform
// superadmin: what the knowledge base learned by itself (official pages' own words, used at once), with Remove. Also
// what the chatbot could not answer, the thumbs up and down, and whether newer MITRE ATT&CK or CWE releases are out.
import { useCallback, useEffect, useState } from 'react'
import { BookOpen, ExternalLink, RefreshCw, Sparkles, ThumbsDown, ThumbsUp, Trash2 } from 'lucide-react'
import client from '../api/client'
import { Spinner, Toast, useToast } from '../components/common/PageParts'
import { safeSourceUrl } from '../utils/chatAnswer'

const errText = (err, fallback) => err?.response?.data?.detail ?? (typeof err?.response?.data?.error === 'string' ? err.response.data.error : null) ?? fallback

function LearnedCard({ entry, onDone, show }) {
  const [confirming, setConfirming] = useState(false)
  const [busy, setBusy] = useState(false)
  const url = safeSourceUrl(entry.source_url)
  const remove = async () => {
    setBusy(true)
    try {
      await client.delete(`/knowledge/learned/${encodeURIComponent(entry.entry_id)}`)
      show('Removed: the chatbot no longer uses it.')
      onDone()
    } catch (err) {
      show(errText(err, 'That did not work.'), 'error')
      setBusy(false)
    }
  }
  return (
    <li className="glass-card p-4 space-y-2">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-sm font-medium text-dark-100">{entry.title}</p>
          <p className="text-xs text-dark-400">
            {entry.phrase && <>Asked as: <span className="text-dark-200">“{entry.phrase}”</span> · </>}from{' '}
            {url
              ? <a href={url} target="_blank" rel="noopener noreferrer" className="text-eagle-400 hover:underline inline-flex items-center gap-1">{entry.source_name}<ExternalLink className="w-3 h-3" aria-hidden="true" /></a>
              : entry.source_name}
            {' '}· {entry.id} · learned {new Date(entry.created_at).toLocaleDateString()}
          </p>
        </div>
        {confirming
          ? (
            <div className="flex gap-2">
              <button type="button" disabled={busy} onClick={remove} className="btn-secondary text-xs py-1.5 !text-red-400">Yes, remove</button>
              <button type="button" disabled={busy} onClick={() => setConfirming(false)} className="btn-secondary text-xs py-1.5">Cancel</button>
            </div>
          )
          : (
            <button type="button" onClick={() => setConfirming(true)} className="btn-secondary flex items-center gap-1 text-xs py-1.5">
              <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />Remove
            </button>
          )}
      </div>
      <blockquote className="border-l-2 border-dark-600 pl-3 text-sm text-dark-300 whitespace-pre-line">{entry.guidance}</blockquote>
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
  const [learning, setLearning] = useState(false)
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

  const learnNow = async () => {
    setLearning(true)
    try {
      const r = (await client.post('/knowledge/learn')).data
      show(`${r.learned} new entr${r.learned === 1 ? 'y' : 'ies'} learned${r.skipped?.length ? `, ${r.skipped.length} question(s) had no usable official page` : ''}.`, r.learned ? 'success' : 'info')
      await load()
    } catch (err) {
      show(errText(err, 'Learning failed.'), 'error')
    } finally {
      setLearning(false)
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
          <p className="text-dark-400 text-sm mt-1">The knowledge base learns by itself: it saves an official page's own words for questions it could not answer, and the chatbot uses them at once. Remove any entry that is not useful.</p>
        </div>
        <div className="flex gap-2">
          <button type="button" onClick={load} disabled={loading} className="btn-secondary flex items-center gap-2 text-sm">
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />Refresh
          </button>
          <button type="button" onClick={learnNow} disabled={learning} className="btn-primary flex items-center gap-2 text-sm">
            <Sparkles className="w-4 h-4" aria-hidden="true" />{learning ? 'Learning…' : 'Learn from gaps now'}
          </button>
        </div>
      </div>
      <Toast toast={toast} />
      {loading && !data ? <Spinner /> : data && (
        <>
          <section className="space-y-3">
            <h2 className="text-sm font-semibold text-dark-100">Learned from official pages ({data.learned.length})</h2>
            {data.learned.length === 0
              ? <p className="text-sm text-dark-500">Nothing learned yet. Every Monday the most asked questions below are looked up on official sites, or when you press “Learn from gaps now”.</p>
              : <ul className="space-y-3">{data.learned.map((e) => <LearnedCard key={e.entry_id} entry={e} onDone={load} show={show} />)}</ul>}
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
