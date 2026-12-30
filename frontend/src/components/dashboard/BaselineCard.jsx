import { Link } from 'react-router-dom'
import { dashboardHref } from './dashboardUtils'
import PanelHeading from '../ui/PanelHeading'
import { osLabel } from '../../utils/osLabel'

// The organisation's security baseline (workers/src/services/securityBaseline.ts baselineSummary): all
// passed checks over all judged checks of the scored computers, how many reach the target, and the share
// passed per BNM RMiT requirement (by_group, weakest first). RMiT says what to control, CIS gives the
// settings, the % is UMEagleEye's (never "% RMiT compliant").
const toneOf = (p, target) => (p == null ? 'text-dark-300' : target != null && p >= target ? 'text-emerald-400' : p >= 80 ? 'text-amber-400' : 'text-red-400')
const barOf = (p, target) => (p == null ? 'bg-dark-600' : target != null && p >= target ? 'bg-emerald-500/70' : p >= 80 ? 'bg-amber-500/70' : 'bg-red-500/70')

export default function BaselineCard({ baseline: b, loading, tenantId }) {
  const below = b && b.percent != null && b.target != null && b.percent < b.target
  // green only against a target: across tenants (each its own target) the figure stays neutral
  const cls = !b || b.percent == null ? 'text-dark-300' : b.target == null ? 'text-dark-50' : below ? (b.percent < 80 ? 'text-red-400' : 'text-amber-400') : 'text-emerald-400'
  const groups = [...(b?.by_group ?? [])].sort((x, y) => (x.percent ?? 101) - (y.percent ?? 101))
  return <div className="glass-card p-5 lg:p-6">
    <PanelHeading title="Security baseline (BNM RMiT)" detail="Computers' settings, each check mapped to the BNM RMiT requirement it supports (settings from the CIS Benchmarks)." />
    {loading ? <div className="h-20 animate-pulse rounded-lg bg-dark-700/35" />
      : !b || b.computers === 0 ? <p className="py-6 text-center text-sm text-dark-400">No computer has reported its baseline yet. Agents send it from the build of 23 November 2026.</p>
      : <div className="grid grid-cols-1 gap-x-8 gap-y-4 lg:grid-cols-3">
        <div>
        <div className="flex flex-wrap items-end gap-x-6 gap-y-2">
          <div>
            <span className={`font-display text-3xl font-semibold tabular-nums ${cls}`}>{b.percent == null ? '—' : `${b.percent}%`}</span>
            <span className="ml-2 text-xs text-dark-400">{b.target != null ? `target ${b.target}%` : 'each organisation\'s own target'}</span>
          </div>
          <Link to={dashboardHref('/alerts', { type: 'security_baseline' }, tenantId)} className="text-sm text-dark-200 hover:text-eagle-400"
            title="Opens the security-baseline alerts: the computers below target">
            <span className="tabular-nums font-semibold">{b.at_target}</span> of <span className="tabular-nums">{b.assessed}</span> computers at target
          </Link>
        </div>
        {b.computers > b.assessed && <p className="mt-1 text-xs text-dark-400">{b.computers - b.assessed} more reported too few readable checks to score (agent not running as Administrator / root).</p>}
        <div className="mt-3 grid grid-cols-2 gap-2">
          {Object.entries(b.by_os).map(([os, v]) => <div key={os} className="rounded-md border border-dark-700/50 px-3 py-2">
            <span className="text-sm font-semibold text-dark-200">{osLabel(os)}</span>
            <span className="block font-display text-xl font-semibold tabular-nums text-dark-100">{v.percent == null ? '—' : `${v.percent}%`}</span>
            <span className="text-xs text-dark-400">{v.at_target} of {v.assessed} at target</span>
          </div>)}
        </div>
        </div>
        {groups.length > 0 && <div>
          <p className="mb-1 text-sm font-semibold text-dark-100">By RMiT requirement <span className="text-xs font-normal text-dark-400">· weakest first</span></p>
          <ul className="space-y-1.5 text-xs">
            {groups.map((g) => <li key={g.group} title={`RMiT ${g.paras}: ${g.passed} of ${g.judged} checks passed (checks that do not apply or could not be read are left out)`}>
              <div className="flex justify-between gap-2">
                <span className="truncate text-dark-200">{g.title}</span>
                <span className={`tabular-nums ${toneOf(g.percent, b.target)}`}>{g.percent == null ? '—' : `${g.percent}%`}</span>
              </div>
              <div className="mt-0.5 h-1 rounded-full bg-dark-700/60"><div className={`h-1 rounded-full ${barOf(g.percent, b.target)}`} style={{ width: `${g.percent ?? 0}%` }} /></div>
            </li>)}
          </ul>
        </div>}
        {b.lowest.length > 0 && <div>
          <p className="mb-1 text-sm font-semibold text-dark-100">Lowest computers</p>
          <ul className="space-y-1 text-xs">
            {b.lowest.map(r => <li key={r.asset_id} className="flex justify-between gap-2">
              <Link to={`/inventory/${r.asset_id}#security-baseline`} className="truncate text-dark-200 hover:text-eagle-400">{r.hostname ?? r.asset_id.slice(0, 8)}</Link>
              <span className={`tabular-nums ${r.percent < r.target ? 'text-amber-400' : 'text-emerald-400'}`}>{r.percent}%</span>
            </li>)}
          </ul>
        </div>}
      </div>}
  </div>
}
