// SLA performance: a sub-page of Alerts (backend GET /events/sla-performance, services/slaPerformance.ts). How the
// organisation keeps its response and resolution SLA per priority, over 30 or 90 days: compliance, MTTA and MTTR,
// what is breached or at risk now, and a 12-week trend. The rules behind each figure are on the SLA policy page.
import { useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { AlertTriangle, ArrowLeft, CheckCircle2, Clock, Hourglass, UserX } from 'lucide-react'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import { Spinner, StatTile } from '../components/common/PageParts'
import { EmptyState, FilterBar, FilterChip, ListPager } from '../components/common/ListParts'
import { EVENT_TYPE_LABELS, TIERS } from '../components/common/alertMeta'
import { hoursText, onTimeBand } from '../utils/fixTime'

const fmt = (v) => Number(v ?? 0).toLocaleString()
const pctText = (v) => (v == null ? '—' : `${v}%`)
// the same bands as the Dashboard's SLA card (utils/fixTime.js onTimeBand)
const pctTone = (v) => ({ good: 'good', fair: 'warning', poor: 'danger' })[onTimeBand(v)] ?? 'muted'
const pctCls = { good: 'text-accent-green', warning: 'text-amber-400', danger: 'text-red-400', muted: 'text-dark-400' }
const when = (iso) => {
  if (!iso) return '—'
  const ms = new Date(iso).getTime() - Date.now()
  const h = Math.abs(ms) / 3_600_000
  const t = h < 48 ? `${Math.max(1, Math.round(h))} h` : `${Math.round(h / 24)} days`
  return ms < 0 ? `${t} ago` : `in ${t}`
}

function PriorityBadge({ p }) {
  const tier = TIERS[Number(String(p).slice(1))]
  return tier ? <span className={`inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded border font-semibold whitespace-nowrap ${tier.cls}`}>{tier.p}<span className="font-normal">{tier.label}</span></span> : p
}

const PAGE_SIZE = 25

// One list (GET /events/sla-performance/list): every alert of its kind, a page at a time, the oldest due first
function AlertList({ kind, title, icon: Icon, due, empty, tenantId }) {
  const [page, setPage] = useState(1)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => { setPage(1) }, [tenantId])
  useEffect(() => {
    let live = true
    setError('')
    client.get('/events/sla-performance/list', { params: { kind, page, page_size: PAGE_SIZE, ...(tenantId ? { tenant_id: tenantId } : {}) } })
      .then(({ data: d }) => { if (live) setData(d) })
      .catch((err) => { if (live) setError(err?.response?.data?.detail || 'Could not list the alerts') })
    return () => { live = false }
  }, [kind, page, tenantId])
  const rows = data?.items ?? []

  return (
    <section className="glass-card overflow-hidden">
      <h2 className="px-5 pt-5 pb-3 text-base font-semibold text-dark-100 flex items-center gap-2"><Icon className="w-4 h-4 text-eagle-400" />{title}
        {data && <span className="text-xs font-normal text-dark-500">({fmt(data.total)})</span>}</h2>
      {error ? <p className="px-5 pb-5 text-sm text-red-400">{error}</p>
        : !data ? <Spinner className="py-10" />
        : rows.length === 0 ? <p className="px-5 pb-5 text-sm text-dark-500">{empty}</p> : (
        <>
        <div className="overflow-x-auto px-5 pb-3">
          <table className="w-full text-sm">
            <thead><tr className="text-xs text-dark-400 border-b border-dark-700/60">
              <th className="py-1.5 text-left font-medium">Priority</th><th className="py-1.5 text-left font-medium">Alert</th>
              <th className="py-1.5 text-left font-medium">Device</th><th className="py-1.5 text-left font-medium">Assignee</th>
              <th className="py-1.5 text-right font-medium">{due === 'ack' ? 'Response due' : 'Resolution due'}</th>
            </tr></thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.event_id} className="border-b border-dark-700/30">
                  <td className="py-1.5 pr-2"><PriorityBadge p={a.priority} /></td>
                  <td className="py-1.5 pr-2"><Link to={`/alerts?event=${encodeURIComponent(a.event_id)}`} className="text-dark-100 hover:text-eagle-400">{EVENT_TYPE_LABELS[a.event_type] ?? a.event_type}</Link>
                    <span className="ml-1 text-[11px] text-dark-500">{a.severity}</span></td>
                  <td className="py-1.5 pr-2 text-dark-300">{a.hostname || a.ip || '—'}</td>
                  <td className="py-1.5 pr-2 text-dark-400">{a.assignee ?? <span className="text-dark-500">Unassigned</span>}</td>
                  <td className="py-1.5 text-right tabular-nums text-dark-300 whitespace-nowrap">{when(due === 'ack' ? a.ack_due_at : a.due_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <ListPager page={page} pageSize={PAGE_SIZE} total={data.total} one="alert" onChange={setPage} />
        </>
      )}
    </section>
  )
}

export default function SlaPerformancePage() {
  const { isPlatformSuperadmin } = useAuth()
  const [searchParams] = useSearchParams()
  // a dashboard link names its tenant
  const [tenantFilter, setTenantFilter] = useState(() => searchParams.get('tenant_id') ?? '')
  const [days, setDays] = useState(30)
  const [data, setData] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let live = true
    setError('')
    setData(null)
    const params = { days, ...(isPlatformSuperadmin && tenantFilter ? { tenant_id: tenantFilter } : {}) }
    client.get('/events/sla-performance', { params })
      .then(({ data: d }) => { if (live) setData(d) })
      .catch((err) => { if (live) setError(err?.response?.data?.detail || 'Could not load the SLA figures') })
    return () => { live = false }
  }, [days, tenantFilter, isPlatformSuperadmin])

  const tot = data?.totals
  const listTenant = isPlatformSuperadmin && tenantFilter ? tenantFilter : null
  const maxWeek = Math.max(1, ...(data?.weekly ?? []).map((w) => w.resolved))

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <Link to="/alerts" className="flex w-fit items-center gap-1 text-xs text-dark-400 hover:text-eagle-400"><ArrowLeft className="h-3.5 w-3.5" /> Alerts</Link>
          <h1 className="page-title mt-1">SLA performance</h1>
          <p className="text-dark-400 text-sm mt-1 max-w-3xl">
            How well alerts are responded to and resolved within their SLA, per priority. The targets and the rules behind each
            figure are in the <Link to="/alerts/sla" className="text-eagle-400 hover:underline">SLA policy</Link>.
          </p>
        </div>
        {isPlatformSuperadmin && <TenantSelector value={tenantFilter} onChange={setTenantFilter} />}
      </div>

      <FilterBar>
        {[30, 90].map((d) => <FilterChip key={d} pressed={days === d} onClick={() => setDays(d)}>Last {d} days</FilterChip>)}
      </FilterBar>

      {error ? <div className="glass-card"><EmptyState icon={AlertTriangle} title="Could not load the SLA figures">{error}</EmptyState></div>
        : !data ? <Spinner className="py-20" /> : (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 2xl:grid-cols-6">
            <StatTile label="Resolution SLA compliance" value={pctText(tot.resolution_pct)} tone={pctTone(tot.resolution_pct)} icon={CheckCircle2}
              sub={`${fmt(tot.resolved_within)} of ${fmt(tot.resolved)} resolved within SLA`} />
            <StatTile label="Response SLA compliance" value={pctText(tot.response_pct)} tone={pctTone(tot.response_pct)} icon={CheckCircle2}
              sub={`${fmt(tot.responded_within)} of ${fmt(tot.responded)} responded to in time`} />
            <StatTile label="MTTA (median)" value={tot.mtta_hours == null ? '—' : hoursText(tot.mtta_hours)} icon={Hourglass} sub="Clock start to first response" />
            <StatTile label="MTTR (median)" value={tot.mttr_hours == null ? '—' : hoursText(tot.mttr_hours)} icon={Clock} sub="Clock start to resolved" />
            <StatTile label="Resolution SLA breached" value={fmt(tot.breached)} tone={tot.breached ? 'danger' : 'muted'} icon={AlertTriangle}
              sub={`Open now · ${fmt(tot.at_risk)} at risk`} />
            <StatTile label="No response in time" value={fmt(tot.response_breached)} tone={tot.response_breached ? 'danger' : 'muted'} icon={UserX}
              sub={`Open now · ${fmt(tot.awaiting_response)} awaiting a response`} />
          </div>

          <section className="glass-card p-5 space-y-3">
            <h2 className="text-base font-semibold text-dark-100">By priority <span className="text-xs font-normal text-dark-500">· compliance and medians over the last {days} days; open counts are now</span></h2>
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead><tr>
                  <th>Priority</th><th className="text-right">Open</th><th className="text-right">At risk</th><th className="text-right">Breached</th>
                  <th className="text-right">No response</th><th className="text-right">Response SLA</th><th className="text-right">MTTA</th>
                  <th className="text-right">Resolution SLA</th><th className="text-right">MTTR</th>
                </tr></thead>
                <tbody>
                  {data.by_priority.map((r) => (
                    <tr key={r.priority}>
                      <td><PriorityBadge p={r.priority} /></td>
                      <td className="text-right tabular-nums">{fmt(r.open)}</td>
                      <td className={`text-right tabular-nums ${r.at_risk ? 'text-amber-400' : 'text-dark-400'}`}>{fmt(r.at_risk)}</td>
                      <td className={`text-right tabular-nums ${r.breached ? 'text-red-400' : 'text-dark-400'}`}>{fmt(r.breached)}</td>
                      <td className={`text-right tabular-nums ${r.response_breached ? 'text-red-400' : 'text-dark-400'}`}>{fmt(r.response_breached)}</td>
                      <td className={`text-right tabular-nums ${pctCls[pctTone(r.response_pct)]}`} title={`${fmt(r.responded_within)} of ${fmt(r.responded)}`}>{pctText(r.response_pct)}</td>
                      <td className="text-right tabular-nums text-dark-300">{r.mtta_hours == null ? '—' : hoursText(r.mtta_hours)}</td>
                      <td className={`text-right tabular-nums ${pctCls[pctTone(r.resolution_pct)]}`} title={`${fmt(r.resolved_within)} of ${fmt(r.resolved)}`}>{pctText(r.resolution_pct)}</td>
                      <td className="text-right tabular-nums text-dark-300">{r.mttr_hours == null ? '—' : hoursText(r.mttr_hours)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-xs text-dark-500">A dash means nothing to measure in the period. Hover a percentage for the counts behind it.</p>
          </section>

          <section className="glass-card p-5 space-y-3">
            <h2 className="text-base font-semibold text-dark-100">Resolution SLA, last 12 weeks</h2>
            <div className="flex items-end gap-2" role="img" aria-label="Alerts resolved per week, and the share within SLA">
              {data.weekly.map((w) => (
                <div key={w.week_end} className="flex flex-1 flex-col items-center gap-1 min-w-0">
                  <span className={`text-[10px] tabular-nums ${pctCls[pctTone(w.pct)]}`}>{pctText(w.pct)}</span>
                  {/* a fixed-height track, so the bar's height is a share of it */}
                  <div className="flex h-28 w-full flex-col justify-end" title={`Week to ${w.week_end}: ${fmt(w.within)} of ${fmt(w.resolved)} resolved within SLA`}>
                    <div className="flex w-full flex-col justify-end overflow-hidden rounded-t bg-dark-600/70"
                      style={{ height: w.resolved ? `${Math.max(4, (w.resolved / maxWeek) * 100)}%` : '2px' }}>
                      <div className="w-full bg-eagle-500/80" style={{ height: `${w.resolved ? (w.within / w.resolved) * 100 : 0}%` }} />
                    </div>
                  </div>
                  <span className="text-[10px] text-dark-500 truncate">{w.week_end.slice(5)}</span>
                  <span className="text-[10px] text-dark-500 tabular-nums">{w.resolved ? fmt(w.resolved) : ''}</span>
                </div>
              ))}
            </div>
            <p className="text-xs text-dark-500">Bar height: alerts resolved that week (the number under it). Filled part: resolved within SLA. Label: SLA compliance.</p>
          </section>

          <div className="grid grid-cols-1 gap-4 2xl:grid-cols-2">
            <AlertList kind="breached" tenantId={listTenant} title="Resolution SLA breached" icon={AlertTriangle} due="resolve" empty="No open alert is past its resolution SLA." />
            <AlertList kind="no_response" tenantId={listTenant} title="No response in time" icon={UserX} due="ack" empty="Every open alert has had a response, or is still within its response SLA." />
            <AlertList kind="at_risk" tenantId={listTenant} title="Resolution SLA at risk" icon={Hourglass} due="resolve" empty="No open alert is in the last quarter of its resolution window." />
          </div>
        </>
      )}
    </div>
  )
}
