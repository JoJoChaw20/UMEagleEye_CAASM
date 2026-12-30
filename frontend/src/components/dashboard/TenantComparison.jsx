import { ArrowRight } from 'lucide-react'
import { postureBand } from '../ui/PostureGauge'
import { monitoringReasons } from './DataHealth'

const number = (value) => value == null ? '—' : Number(value).toLocaleString()

// The platform superadmin's "All Tenants" view (GET /dashboard/tenants): one row per organisation, worst
// posture first, so organisations are compared side by side instead of added together. Each figure follows
// the same rule as that organisation's own dashboard; a click on a row opens it.
export default function TenantComparison({ data, loading, error, onSelect }) {
  const items = data?.items ?? []
  const cell = 'px-3 py-2.5 text-right tabular-nums'
  const warn = (n, tone = 'text-amber-400') => (Number(n) > 0 ? tone : 'text-dark-400')
  return (
    <section aria-labelledby="tenants-title" className="rounded-xl border border-dark-700/80 bg-dark-800 shadow-panel">
      <div className="flex flex-wrap items-start justify-between gap-3 px-5 pt-5">
        <div>
          <div className="flex items-center gap-2.5"><span aria-hidden="true" className="trace-node" /><h2 id="tenants-title" className="text-base font-semibold text-dark-50">Organisations</h2></div>
          <p className="mt-1 pl-[17.5px] text-xs text-dark-400">
            Each organisation on its own, the one most in need first. The sections below add all organisations together: open one to see its own figures.
          </p>
        </div>
      </div>
      <div className="mt-3 overflow-x-auto">
        {loading ? <div className="mx-5 mb-5 h-24 animate-pulse rounded-lg bg-dark-700/40" />
          : error ? <p className="px-5 pb-5 text-xs text-amber-400">The organisation comparison could not be loaded.</p>
            : items.length === 0 ? <p className="px-5 pb-5 text-xs text-dark-500">No organisations yet.</p> : (
              <table className="w-full min-w-[1080px] text-sm">
                <thead>
                  <tr className="border-y border-dark-700/60 text-[11px] uppercase tracking-[0.06em] text-dark-400">
                    <th scope="col" className="px-5 py-2 text-left font-medium">Organisation</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">Posture</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">Critical threats</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">Overdue security fixes</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">Unreviewed devices</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">My Assets</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">Agents reporting</th>
                    <th scope="col" className="px-3 py-2 text-left font-medium">Monitoring</th>
                    <th scope="col" className="px-3 py-2 text-right font-medium">Open alerts</th>
                    <th scope="col" className="w-10 px-3 py-2"><span className="sr-only">Open</span></th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((t) => {
                    const band = postureBand(t.posture_score)
                    const agentsDown = t.agents_total > 0 && t.agents_online < t.agents_total
                    return (
                      <tr key={t.tenant_id} onClick={() => onSelect(t.tenant_id)}
                        className={`cursor-pointer border-b border-dark-700/40 transition-colors last:border-b-0 hover:bg-dark-900/50 ${t.is_active ? '' : 'opacity-60'}`}>
                        <th scope="row" className="px-5 py-2.5 text-left font-medium text-dark-100">
                          <button type="button" onClick={(e) => { e.stopPropagation(); onSelect(t.tenant_id) }}
                            className="text-left hover:text-eagle-400 focus-visible:text-eagle-400">{t.name}</button>
                          {!t.is_active && <span className="ml-2 rounded border border-dark-600 px-1.5 py-0.5 text-[10px] font-normal text-dark-400">inactive</span>}
                        </th>
                        <td className={cell}>
                          <span className={`font-semibold ${band.text}`}>{number(t.posture_score)}</span>
                          <span className="ml-1.5 text-[11px] text-dark-500">{band.label}</span>
                        </td>
                        <td className={`${cell} font-semibold ${warn(t.critical_threats, 'text-red-400')}`}>{number(t.critical_threats)}</td>
                        <td className={`${cell} font-semibold ${warn(t.overdue_fixes, 'text-red-400')}`}>{number(t.overdue_fixes)}</td>
                        <td className={`${cell} ${warn(t.unreviewed_devices)}`}>{number(t.unreviewed_devices)}</td>
                        <td className={`${cell} text-dark-200`}>{number(t.my_assets)}<span className="text-[11px] text-dark-500"> of {number(t.assets)}</span></td>
                        <td className={`${cell} ${t.agents_total === 0 ? 'text-dark-500' : agentsDown ? 'text-amber-400' : 'text-emerald-400'}`}>
                          {t.agents_total === 0 ? 'none' : `${number(t.agents_online)} of ${number(t.agents_total)}`}
                        </td>
                        <td className="max-w-[260px] px-3 py-2.5 text-xs">
                          {!t.monitoring?.monitored ? <span className="text-dark-500">Not monitored yet</span>
                            : t.monitoring.interrupted
                              ? <span className="block text-red-300"><b className="font-semibold text-red-400">Interrupted</b>
                                <ul className="mt-0.5 list-disc space-y-0.5 pl-4 marker:text-red-400/60">{monitoringReasons(t.monitoring).map((r) => <li key={r}>{r}</li>)}</ul>
                              </span>
                              : <span className="text-emerald-400">Healthy</span>}
                        </td>
                        <td className={`${cell} text-dark-300`}>{number(t.open_alerts)}</td>
                        <td className="px-3 py-2.5 text-dark-500"><ArrowRight className="h-4 w-4" aria-hidden="true" /></td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}
      </div>
    </section>
  )
}
