import { Link } from 'react-router-dom'
import { AlertTriangle, CheckCircle2 } from 'lucide-react'
import { timeAgo } from '../common/alertMeta'
import { dashboardHref } from './dashboardUtils'

const number = (value) => Number(value ?? 0).toLocaleString()

// Data health, the first line of the dashboard: can the figures below be trusted? Agents reporting,
// the last active scan and passive listening (GET /dashboard/summary collection), and a scan that
// failed after the last one that completed. Red when monitoring is interrupted.
export default function DataHealth({ collection, loading, tenantId, canAgents, canScans }) {
  if (loading || !collection) {
    return <div className="h-11 animate-pulse rounded-xl border border-dark-700/60 bg-dark-800/60" />
  }
  const total = Number(collection.agents_total ?? 0)
  const online = Number(collection.agents_online ?? 0)
  const late = Number(collection.agents_degraded ?? 0)
  const offline = Number(collection.agents_offline ?? 0)
  const active = collection.last_active_scan
  const passive = collection.last_passive_scan
  // a failure stands until a scan of its type (an active one of the same subnet) completes after it
  const last = { active, passive }
  const cleared = (f) => {
    const l = last[f.scan_type]
    return !!l?.completed_at && new Date(l.completed_at) > new Date(f.started_at) && (f.scan_type !== 'active' || l.subnet === f.subnet)
  }
  const failed = (type) => (collection.recent_failures ?? []).find((f) => f.scan_type === type && !cleared(f))
  const failActive = failed('active')
  const failPassive = failed('passive')
  const agentsDown = total > 0 && offline + late > 0
  const degraded = agentsDown || !!failActive || !!failPassive

  const link = (allowed, to, body, cls) => allowed
    ? <Link to={dashboardHref(to, {}, tenantId)} className={`${cls} hover:underline`}>{body}</Link>
    : <span className={cls}>{body}</span>
  const sep = <span aria-hidden="true" className="text-dark-600">·</span>

  return (
    <div role="status" aria-label="Data health"
      className={`flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-xl border px-4 py-2.5 text-sm ${degraded ? 'border-red-500/30 bg-red-500/[0.07]' : 'border-dark-700/70 bg-dark-800'}`}>
      {degraded
        ? <AlertTriangle className="h-4 w-4 flex-shrink-0 text-red-400" />
        : <CheckCircle2 className="h-4 w-4 flex-shrink-0 text-emerald-400" />}
      <span className={`font-semibold ${degraded ? 'text-red-400' : 'text-emerald-400'}`}>{degraded ? 'Monitoring interrupted' : 'Monitoring healthy'}</span>
      {sep}
      {link(canAgents, '/agents',
        total === 0 ? 'No agents registered'
          : <>Agents <b className="tabular-nums">{number(online)}/{number(total)}</b> reporting{agentsDown ? <> · {offline > 0 && <>{number(offline)} offline</>}{offline > 0 && late > 0 && ', '}{late > 0 && <>{number(late)} late</>}</> : null}</>,
        agentsDown ? 'text-red-300' : 'text-dark-200')}
      {sep}
      {failActive
        ? link(canScans, '/discovery', <>Active scan{failActive.subnet ? ` of ${failActive.subnet}` : ''} failed {timeAgo(failActive.started_at)}: inventory may be stale</>, 'text-red-300')
        : link(canScans, '/discovery', <>Active scan {active?.completed_at ? timeAgo(active.completed_at) : 'not run yet'}</>, 'text-dark-200')}
      {sep}
      {failPassive
        ? link(canScans, '/discovery', <>Passive listening failed {timeAgo(failPassive.started_at)}</>, 'text-red-300')
        : link(canScans, '/discovery', <>Passive listening {passive?.completed_at ? timeAgo(passive.completed_at) : 'not run yet'}</>, 'text-dark-300')}
    </div>
  )
}
