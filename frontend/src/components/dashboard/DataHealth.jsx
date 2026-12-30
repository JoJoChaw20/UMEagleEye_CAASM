import { Link } from 'react-router-dom'
import { ArrowUpRight } from 'lucide-react'
import { timeAgo } from '../common/alertMeta'
import { dashboardHref } from './dashboardUtils'

const number = (value) => Number(value ?? 0).toLocaleString()

// Why an organisation's monitoring is interrupted (GET /dashboard/tenants items[].monitoring), in short phrases
export function monitoringReasons(m) {
  if (!m) return []
  return [
    m.agents_offline > 0 && `${number(m.agents_offline)} agent${m.agents_offline === 1 ? '' : 's'} offline`,
    m.agents_late > 0 && `${number(m.agents_late)} agent${m.agents_late === 1 ? '' : 's'} reporting late`,
    m.failed_active && `active scan${m.failed_active.subnet ? ` of ${m.failed_active.subnet}` : ''} failed ${timeAgo(m.failed_active.started_at)}`,
    m.failed_passive && `passive listening failed ${timeAgo(m.failed_passive.started_at)}`,
  ].filter(Boolean)
}

// The Monitoring card in the platform superadmin's All Tenants view: agents and scans belong to one
// organisation each, so they are not added together; the card names the organisations whose monitoring
// is interrupted, and why. A click opens that organisation's dashboard.
export function MonitoringAcrossTenants({ tenants, loading, error, onSelect }) {
  if (loading) return <div className="h-[132px] animate-pulse rounded-xl border border-dark-700/60 bg-dark-800/60" />
  const items = tenants?.items ?? []
  const monitored = items.filter((t) => t.monitoring?.monitored)
  const down = monitored.filter((t) => t.monitoring.interrupted)
  const unmonitored = items.length - monitored.length
  return (
    <section aria-labelledby="monitoring-title"
      className={`rounded-xl border bg-dark-800 p-5 shadow-panel ${down.length ? 'border-red-500/30' : 'border-dark-700/80'}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5"><span aria-hidden="true" className="trace-node" /><h2 id="monitoring-title" className="text-lg font-semibold text-dark-50">Monitoring</h2></div>
          <p className="mt-1 pl-[17.5px] text-sm text-dark-400">
            {error || !tenants ? 'Monitoring by organisation is unavailable.'
              : <>Interrupted in <b className="tabular-nums text-dark-100">{down.length}</b> of {monitored.length} monitored organisations{unmonitored > 0 ? ` · ${unmonitored} with no agent or scan yet` : ''}. Choose one to see its agents and scans.</>}
          </p>
        </div>
        {!error && tenants && <span role="status" className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${down.length ? 'border-red-500/30 bg-red-500/10 text-red-400' : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400'}`}>
          {down.length ? `${down.length} interrupted` : 'All healthy'}
        </span>}
      </div>
      {down.length > 0 && <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
        {down.map((t) => (
          <button key={t.tenant_id} type="button" onClick={() => onSelect(t.tenant_id)}
            className="group rounded-lg border border-dark-700/60 px-3 py-2.5 text-left transition-colors hover:border-dark-600 hover:bg-dark-900">
            <span className="flex items-start justify-between gap-2">
              <span className="truncate text-sm font-medium text-dark-100 group-hover:text-eagle-400">{t.name}</span>
              <ArrowUpRight className="h-3.5 w-3.5 flex-shrink-0 text-dark-600 transition-colors group-hover:text-eagle-400" />
            </span>
            <span className="mt-0.5 block text-xs text-dark-400">Agents {number(t.agents_online)} / {number(t.agents_total)} reporting</span>
            <ul className="mt-1 list-disc space-y-0.5 pl-4 text-xs leading-snug text-red-300 marker:text-red-400/60">
              {monitoringReasons(t.monitoring).map((r) => <li key={r}>{r}</li>)}
            </ul>
          </button>
        ))}
      </div>}
    </section>
  )
}

// The Monitoring rule, for one organisation (GET /dashboard/summary collection): agents late or offline, and a
// failed active or passive scan that no later completed scan of its type (an active one of the same subnet) cleared.
// Also used by Needs attention to say the figures may be out of date.
export function monitoringStatus(collection) {
  if (!collection) return null
  const total = Number(collection.agents_total ?? 0)
  const online = Number(collection.agents_online ?? 0)
  const late = Number(collection.agents_degraded ?? 0)
  const offline = Number(collection.agents_offline ?? 0)
  const active = collection.last_active_scan
  const passive = collection.last_passive_scan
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
  const reasons = monitoringReasons({
    agents_offline: total > 0 ? offline : 0, agents_late: total > 0 ? late : 0,
    failed_active: failActive ? { subnet: failActive.subnet, started_at: failActive.started_at } : null,
    failed_passive: failPassive ? { started_at: failPassive.started_at } : null,
  })
  return { total, online, late, offline, active, passive, failActive, failPassive, agentsDown, degraded, reasons }
}

// One tile of the card: a link when the user may open the page, plain otherwise.
function Tile({ to, label, value, detail, bad, children }) {
  const body = (
    <>
      <span className="flex items-start justify-between gap-2">
        <span className="text-sm font-semibold text-dark-200">{label}</span>
        {to && <ArrowUpRight className="h-3.5 w-3.5 flex-shrink-0 text-dark-600 transition-colors group-hover:text-eagle-400" />}
      </span>
      <span className={`mt-1 block font-display text-xl font-semibold tabular-nums ${bad ? 'text-red-400' : 'text-dark-50'}`}>{value}</span>
      {children}
      <span className={`mt-1 block text-xs leading-snug ${bad ? 'text-red-300' : 'text-dark-400'}`}>{detail}</span>
    </>
  )
  const cls = 'group block rounded-lg border border-dark-700/60 px-3 py-2.5'
  return to
    ? <Link to={to} className={`${cls} transition-colors hover:border-dark-600 hover:bg-dark-900`}>{body}</Link>
    : <div className={cls}>{body}</div>
}

// Monitoring, the first card of the dashboard: can the figures below be trusted? Agents reporting, the
// last active scan and passive listening (GET /dashboard/summary collection), and a scan that failed
// after the last one that completed. It replaces the old Agents card and failed-scan banner.
export default function DataHealth({ collection, loading, tenantId, canAgents, canScans }) {
  if (loading || !collection) {
    return <div className="h-[132px] animate-pulse rounded-xl border border-dark-700/60 bg-dark-800/60" />
  }
  const { total, online, late, offline, active, passive, failActive, failPassive, agentsDown, degraded } = monitoringStatus(collection)
  const agentsTo = canAgents ? dashboardHref('/agents', {}, tenantId) : null
  const scansTo = canScans ? dashboardHref('/discovery', {}, tenantId) : null

  return (
    <section aria-labelledby="monitoring-title"
      className={`rounded-xl border bg-dark-800 p-5 shadow-panel ${degraded ? 'border-red-500/30' : 'border-dark-700/80'}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2.5"><span aria-hidden="true" className="trace-node" /><h2 id="monitoring-title" className="text-lg font-semibold text-dark-50">Monitoring</h2></div>
          <p className="mt-1 pl-[17.5px] text-sm text-dark-400">Whether agents and scans are reporting, so the figures below are current.</p>
        </div>
        <span role="status" className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${degraded ? 'border-red-500/30 bg-red-500/10 text-red-400' : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400'}`}>
          {degraded ? 'Interrupted' : 'Healthy'}
        </span>
      </div>
      <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-3">
        <Tile to={agentsTo} label="Agents reporting" bad={agentsDown}
          value={total === 0 ? 'None' : <>{number(online)}<span className="text-base text-dark-500"> / {number(total)}</span></>}
          detail={total === 0 ? 'No agents registered yet'
            : agentsDown ? [offline > 0 && `${number(offline)} offline`, late > 0 && `${number(late)} late`].filter(Boolean).join(', ') + ': their devices are not being updated'
              : 'All agents reporting'}>
          {total > 0 && <span className="mt-1.5 flex h-1.5 overflow-hidden rounded-full bg-dark-700/60" aria-hidden="true">
            <span className="bg-emerald-500" style={{ width: `${(online / total) * 100}%` }} />
            <span className="bg-amber-400" style={{ width: `${(late / total) * 100}%` }} />
            <span className="bg-red-500/80" style={{ width: `${(offline / total) * 100}%` }} />
          </span>}
        </Tile>
        <Tile to={scansTo} label="Active scan" bad={!!failActive}
          value={failActive ? `Failed ${timeAgo(failActive.started_at)}` : active?.completed_at ? timeAgo(active.completed_at) : 'Not run yet'}
          detail={failActive ? `${failActive.subnet ? `Scan of ${failActive.subnet} failed` : 'The last scan failed'}: the inventory may be out of date`
            : active ? `Last completed${active.subnet ? ` on ${active.subnet}` : ''}${active.hosts != null ? `, ${number(active.hosts)} hosts` : ''}` : 'Run a discovery scan from an agent'} />
        <Tile to={scansTo} label="Passive listening" bad={!!failPassive}
          value={failPassive ? `Failed ${timeAgo(failPassive.started_at)}` : passive?.completed_at ? timeAgo(passive.completed_at) : 'Not run yet'}
          detail={failPassive ? 'Listening failed: new devices may be missed'
            : passive ? `Last completed${passive.hosts != null ? `, ${number(passive.hosts)} hosts heard` : ''}` : 'Not started on any agent'} />
      </div>
    </section>
  )
}
