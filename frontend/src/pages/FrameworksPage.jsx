// Frameworks: the organisation-level requirements of a framework (BNM RMiT now; the PDPA next) with the live
// figure UMEagleEye holds for each, a status, and a link to the list behind it (backend routes/frameworks.ts,
// lib/frameworks/*). Built like the Threat Intel and Integrations pages: summary tiles that filter, one filter
// bar, one table, details in the side panel. No overall score: it shows evidence, never "compliant".
import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { AlertTriangle, ArrowRight, CheckCircle2, CircleDashed, Info, Landmark } from 'lucide-react'
import client from '../api/client'
import { SidePanel, Spinner, StatTile, Tabs, ago } from '../components/common/PageParts'
import { EmptyState, FilterBar, FilterChip, ListTotal } from '../components/common/ListParts'
import { Badge } from '../components/threatintel/tiParts'

const STATUS = {
  attention: { label: 'Needs attention', icon: AlertTriangle, cls: 'border-amber-500/40 bg-amber-500/10 text-amber-300' },
  partial:   { label: 'Partial evidence', icon: CircleDashed, cls: 'border-sky-500/40 bg-sky-500/10 text-sky-300' },
  ok:        { label: 'No open issues', icon: CheckCircle2, cls: 'border-green-500/40 bg-green-500/10 text-green-300' },
  info:      { label: 'Measured, not judged', icon: Info, cls: 'border-dark-600 bg-dark-700/60 text-dark-300' },
}
const ORDER = ['attention', 'partial', 'ok', 'info']

function StatusBadge({ status }) {
  const s = STATUS[status] ?? STATUS.info
  return <Badge cls={s.cls}><s.icon className="mr-1 h-3 w-3" />{s.label}</Badge>
}

function RowPanel({ row, onClose }) {
  return (
    <SidePanel title={row.title} subtitle={row.ref} onClose={onClose}
      footer={<Link to={row.link} className="btn-primary inline-flex items-center gap-2 text-sm">Open the list<ArrowRight className="h-4 w-4" /></Link>}>
      <div className="space-y-5 text-sm">
        <div><StatusBadge status={row.status} /></div>
        <section>
          <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-dark-400">What it asks</h3>
          <p className="text-dark-200">{row.asks}</p>
        </section>
        <section>
          <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-dark-400">What UMEagleEye shows</h3>
          <p className="text-dark-100">{row.figure}</p>
          {row.detail && <p className="mt-1 text-dark-300">{row.detail}</p>}
        </section>
        <section>
          <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-dark-400">How the status is decided</h3>
          <p className="text-dark-300">{row.rule}</p>
        </section>
      </div>
    </SidePanel>
  )
}

export default function FrameworksPage() {
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const [frameworks, setFrameworks] = useState([])
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [status, setStatus] = useState('')
  const [openId, setOpenId] = useState(null)
  const active = searchParams.get('framework') || frameworks[0]?.id || 'rmit'

  useEffect(() => {
    client.get('/frameworks').then(({ data: d }) => setFrameworks(d.frameworks ?? [])).catch(() => setFrameworks([{ id: 'rmit', title: 'BNM RMiT' }]))
  }, [])

  useEffect(() => {
    let live = true
    setData(null); setError(''); setStatus(''); setOpenId(null)
    client.get(`/frameworks/${active}`)
      .then(({ data: d }) => { if (live) setData(d) })
      .catch((err) => { if (live) setError(err?.response?.data?.detail || 'Could not load the figures') })
    return () => { live = false }
  }, [active])

  const rows = useMemo(() => {
    const all = data?.rows ?? []
    return status ? all.filter((r) => r.status === status) : all
  }, [data, status])
  const open = data?.rows.find((r) => r.id === openId) ?? null
  const counts = data?.counts ?? {}

  return (
    <div className="space-y-6">
      <div>
        <h1 className="page-title">Frameworks</h1>
        <p className="mt-1 max-w-3xl text-sm text-dark-400">
          What UMEagleEye can show for the requirements of Malaysian frameworks, from live data, with a link to the list behind each
          figure. It is evidence for your own assessment, not a compliance rating: there is no overall score.
        </p>
      </div>

      {frameworks.length > 1 && (
        <Tabs label="Framework" active={active} onChange={(id) => setSearchParams({ framework: id })}
          tabs={frameworks.map((f) => ({ id: f.id, label: f.title }))} />
      )}

      {error ? (
        <div className="glass-card"><EmptyState icon={Landmark} title="Could not load the figures">{error}</EmptyState></div>
      ) : !data ? <Spinner className="py-20" /> : (
        <>
          <p className="max-w-3xl text-sm text-dark-300">{data.intro}</p>

          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            {ORDER.map((s) => (
              <StatTile key={s} label={STATUS[s].label} icon={STATUS[s].icon} value={counts[s] ?? 0}
                tone={s === 'attention' ? (counts[s] ? 'warning' : 'muted') : s === 'ok' ? 'good' : 'muted'}
                sub={s === 'attention' ? 'requirements with something to fix' : s === 'partial' ? 'UMEagleEye covers part of them'
                  : s === 'ok' ? 'nothing open in UMEagleEye' : 'shown for information'}
                onClick={() => setStatus(status === s ? '' : s)} title={`Show only: ${STATUS[s].label}`} />
            ))}
          </div>

          <div className="space-y-3">
            <FilterBar>
              <FilterChip pressed={!status} onClick={() => setStatus('')} count={data.rows.length}>All</FilterChip>
              {ORDER.map((s) => (
                <FilterChip key={s} pressed={status === s} onClick={() => setStatus(status === s ? '' : s)} count={counts[s] ?? 0}>{STATUS[s].label}</FilterChip>
              ))}
              <ListTotal><b>{rows.length}</b> {rows.length === 1 ? 'requirement' : 'requirements'}</ListTotal>
            </FilterBar>
            <div className="glass-card overflow-hidden">
              {rows.length === 0 ? (
                <EmptyState icon={Landmark} title="No requirement with this status" filtered onClear={() => setStatus('')} />
              ) : (
                <div className="overflow-x-auto">
                  <table className="data-table">
                    <thead><tr><th>Requirement</th><th>What UMEagleEye shows</th><th>Status</th><th className="actions-col">List</th></tr></thead>
                    <tbody>
                      {rows.map((r) => (
                        <tr key={r.id} tabIndex={0} className="cursor-pointer hover:bg-dark-700/30"
                          onClick={() => setOpenId(r.id)} onKeyDown={(e) => { if (e.key === 'Enter') setOpenId(r.id) }}>
                          <td className="min-w-[14rem]">
                            <div className="text-sm font-medium text-dark-100">{r.title}</div>
                            <div className="text-[11px] text-dark-500">{r.ref}</div>
                          </td>
                          <td className="min-w-[18rem] text-sm">
                            <div className="text-dark-100">{r.figure}</div>
                            {r.detail && <div className="mt-0.5 text-xs text-dark-400">{r.detail}</div>}
                          </td>
                          <td><StatusBadge status={r.status} /></td>
                          <td className="actions-col" onClick={(e) => e.stopPropagation()}>
                            <button type="button" onClick={() => navigate(r.link)} title="Open the list behind this figure"
                              className="btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1 text-xs">Open<ArrowRight className="h-3.5 w-3.5" /></button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          <details className="glass-card px-4 py-3">
            <summary className="cursor-pointer text-sm font-medium text-dark-200">
              Outside UMEagleEye <span className="text-dark-500">({data.outside.length})</span>
            </summary>
            <p className="mt-2 text-xs text-dark-400">Requirements UMEagleEye has no evidence for. They are listed so this page is never read as full coverage.</p>
            <ul className="mt-2 grid gap-1 text-sm sm:grid-cols-2">
              {data.outside.map((o) => (
                <li key={o.ref} className="text-dark-300"><span className="text-[11px] text-dark-500">{o.ref}</span> · {o.title}</li>
              ))}
            </ul>
          </details>

          <p className="text-xs text-dark-500">
            {data.issue}. Figures as of {ago(data.generated_at)}; they are kept for up to 5 minutes. Paragraphs are cited and paraphrased.
          </p>
        </>
      )}

      {open && <RowPanel row={open} onClose={() => setOpenId(null)} />}
    </div>
  )
}
