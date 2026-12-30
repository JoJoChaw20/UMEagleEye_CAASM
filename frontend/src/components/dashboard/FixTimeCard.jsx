import { Link } from 'react-router-dom'
import { dashboardHref } from './dashboardUtils'
import PanelHeading from '../ui/PanelHeading'
import { EVENT_TYPE_LABELS } from '../common/alertMeta'
import { hoursText, onTimeBand, workText } from '../../utils/fixTime'

const fmt = value => Number(value ?? 0).toLocaleString()
const BAND = { good: 'text-emerald-400', fair: 'text-amber-400', poor: 'text-red-400' }

// The management view of the resolution SLA (workers/src/services/fixTime.ts): what is past its SLA or due in
// the next 7 days, in alerts and estimated hours; SLA compliance; and how long fixes actually take here (MTTR).
export default function FixTimeCard({ fixTime, loading, tenantId }) {
  const ft = fixTime
  const onTime = ft?.on_time_30d ?? {}
  // past SLA, split: fixes (P1-P3) and reviews (P4: changes, new devices), so reviews do not hide the fixes
  const fixes = ft?.overdue_fixes ?? null
  // overdue reviews other than new devices: new devices waiting for review are the Unreviewed devices, counted once
  const nd = ft?.new_device_reviews ?? null
  const reviews = ft && fixes ? {
    count: ft.overdue.count - fixes.count - (nd?.overdue ?? 0),
    hours: Math.round((ft.overdue.hours - fixes.hours - (nd?.overdue_hours ?? 0)) * 10) / 10,
  } : null
  // the work table: the review row split into new devices and other changes, so each is read once
  const workRows = !ft ? [] : ft.by_effort.flatMap((r) => r.key !== 'review' || !nd?.open ? [r] : [
    { ...r, key: 'review_device', label: 'Review a new device', note: 'the Unreviewed devices', open: nd.open, overdue: nd.overdue, hours: nd.hours },
    { ...r, open: r.open - nd.open, overdue: r.overdue - nd.overdue, hours: Math.round((r.hours - nd.hours) * 10) / 10 },
  ]).filter((r) => r.open > 0)
  const tiles = ft ? [
    ...(fixes ? [
      { label: 'Overdue security fixes', value: fmt(fixes.count), sub: `${workText(fixes.hours)} of work`, cls: fixes.count ? 'text-red-400' : 'text-dark-100',
        to: dashboardHref('/alerts', { view: 'overdue', tier_max: '3' }, tenantId) },
      { label: 'Overdue change reviews', value: fmt(reviews.count), sub: `${workText(reviews.hours)} of work: configuration changes, opened ports${nd ? '. New devices are under Unreviewed devices' : ''}`, cls: reviews.count ? 'text-amber-400' : 'text-dark-100',
        to: dashboardHref('/alerts', { view: 'overdue', tier: '4', ...(nd ? { exclude_type: 'new_device' } : {}) }, tenantId) },
    ] : [
      { label: 'SLA breached', value: fmt(ft.overdue.count), sub: `${workText(ft.overdue.hours)} of work`, cls: ft.overdue.count ? 'text-red-400' : 'text-dark-100',
        to: dashboardHref('/alerts', { view: 'overdue' }, tenantId) },
    ]),
    { label: 'SLA due in 7 days', value: fmt(ft.due_7d.count), sub: `${workText(ft.due_7d.hours)} of work`, cls: ft.due_7d.count ? 'text-amber-400' : 'text-dark-100',
      to: dashboardHref('/alerts', { view: 'due-soon' }, tenantId) },
    { label: 'Work waiting', value: `${Math.round(ft.open.hours)} h`, sub: `${fmt(ft.open.count)} open alerts${ft.open.hours >= 16 ? `, ~${Math.round(ft.open.hours / 0.8) / 10} working days` : ''}`, cls: 'text-dark-100' },
    { label: 'SLA compliance', value: onTime.pct == null ? '—' : `${onTime.pct}%`, sub: `${fmt(onTime.on_time)} of ${fmt(onTime.resolved)} resolved within SLA, 30 days`,
      cls: BAND[onTimeBand(onTime.pct)] ?? 'text-dark-100', to: dashboardHref('/alerts/sla/performance', {}, tenantId) },
  ] : []
  return <div className="glass-card p-5 lg:p-6">
    <PanelHeading title="Resolution SLA" detail="What is late or due soon, the work it takes, and how long fixes take here." />
    {loading ? <div className="h-20 animate-pulse rounded-lg bg-dark-700/35" /> : !ft ? <p className="py-6 text-center text-sm text-dark-400">SLA data unavailable.</p> : <>
      <div className={`grid grid-cols-2 gap-2 ${fixes ? 'md:grid-cols-3 xl:grid-cols-5' : 'md:grid-cols-4'}`}>
        {tiles.map(t => {
          const body = <>
            <span className="text-sm font-semibold text-dark-200">{t.label}</span>
            <span className={`mt-1 block font-display text-2xl font-semibold tabular-nums ${t.cls}`}>{t.value}</span>
            <span className="text-xs text-dark-400">{t.sub}</span>
          </>
          return t.to
            ? <Link key={t.label} to={t.to} className="rounded-md border border-dark-700/50 px-3 py-2.5 hover:border-dark-600 hover:bg-dark-900">{body}</Link>
            : <div key={t.label} className="rounded-md border border-dark-700/50 px-3 py-2.5">{body}</div>
        })}
      </div>
      <div className="mt-6 grid grid-cols-1 gap-6 xl:grid-cols-5">
        {/* the open work as a table: what kind, how many, how many late, how long it takes */}
        <div className="xl:col-span-3">
          <p className="mb-2 text-sm font-semibold text-dark-100">Open work by type</p>
          {workRows.length === 0 ? <p className="text-sm text-dark-400">No open alerts.</p> : (
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-dark-700/60 text-xs text-dark-400">
                  <th scope="col" className="py-1.5 pr-3 text-left font-medium">Work</th>
                  <th scope="col" className="px-3 py-1.5 text-right font-medium">Open</th>
                  <th scope="col" className="px-3 py-1.5 text-right font-medium">Late</th>
                  <th scope="col" className="py-1.5 pl-3 text-right font-medium">Time needed</th>
                </tr>
              </thead>
              <tbody>
                {[...workRows].sort((a, b) => b.overdue - a.overdue || b.hours - a.hours).map(r => (
                  <tr key={r.key} className="border-b border-dark-700/40 last:border-b-0">
                    <th scope="row" className="py-2 pr-3 text-left font-normal">
                      <span className="block font-medium text-dark-100">{r.label}</span>
                      <span className="block text-xs text-dark-400">about {workText(r.hours_each)} each{r.note ? `: ${r.note}` : ''}</span>
                    </th>
                    <td className="px-3 py-2 text-right font-semibold tabular-nums text-dark-100">{fmt(r.open)}</td>
                    <td className={`px-3 py-2 text-right font-semibold tabular-nums ${r.overdue ? 'text-red-400' : 'text-dark-500'}`}>{r.overdue ? fmt(r.overdue) : '—'}</td>
                    <td className="py-2 pl-3 text-right tabular-nums text-dark-200">{workText(r.hours)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        {/* how long fixes really take here */}
        <div className="xl:col-span-2">
          <p className="mb-2 text-sm font-semibold text-dark-100">How long fixes take here <span className="text-xs font-normal text-dark-400">· typical, last 90 days</span></p>
          {ft.time_to_resolve.length === 0 ? <p className="text-sm text-dark-400">Nothing resolved in 90 days yet.</p> : (
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-dark-700/60 text-xs text-dark-400">
                  <th scope="col" className="py-1.5 pr-3 text-left font-medium">Alert type</th>
                  <th scope="col" className="px-3 py-1.5 text-right font-medium">Typical time</th>
                  <th scope="col" className="py-1.5 pl-3 text-right font-medium">Fixed</th>
                </tr>
              </thead>
              <tbody>
                {ft.time_to_resolve.slice(0, 6).map(r => (
                  <tr key={r.type} className="border-b border-dark-700/40 last:border-b-0" title={r.reliable ? undefined : `Fewer than ${ft.min_resolved} fixed: not yet a reliable guide`}>
                    <th scope="row" className="py-2 pr-3 text-left font-medium text-dark-100">{EVENT_TYPE_LABELS[r.type] ?? r.type}</th>
                    <td className={`px-3 py-2 text-right font-semibold tabular-nums ${r.reliable ? 'text-dark-100' : 'text-dark-400'}`}>{hoursText(r.median_hours)}</td>
                    <td className="py-2 pl-3 text-right tabular-nums text-dark-300">
                      {fmt(r.resolved)}{!r.reliable && <span className="ml-1.5 rounded border border-dark-600 px-1 py-px text-[10px] text-dark-400">few</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
      <p className="mt-4 text-xs text-dark-400">Time needed is an estimate per alert. Deadlines follow your SLA policy (Alerts › SLA policy).</p>
    </>}
  </div>
}
