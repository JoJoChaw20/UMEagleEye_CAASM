import { ArrowRight } from 'lucide-react'
import { Link } from 'react-router-dom'
import { dashboardHref } from './dashboardUtils'
import SectionHeader from '../ui/SectionHeader'
import PanelHeading from '../ui/PanelHeading'
import FixTimeCard from './FixTimeCard'

const fmt = value => Number(value ?? 0).toLocaleString()
const STATUSES = [
  { id: 'open', label: 'Open', color: 'bg-sev-critical', text: 'text-red-400' },
  { id: 'acknowledged', label: 'Acknowledged', color: 'bg-sev-medium', text: 'text-amber-400' },
  { id: 'in_progress', label: 'In progress', color: 'bg-eagle-500', text: 'text-eagle-400' },
  { id: 'resolved', label: 'Resolved', color: 'bg-sev-low', text: 'text-emerald-400' },
]

function RemediationProgress({ remediation, loading, onManage, tenantId }) {
  const counts = Object.fromEntries(STATUSES.map(s => [s.id, Number(remediation?.by_status?.[s.id] ?? 0)]))
  const total = Object.values(counts).reduce((sum, value) => sum + value, 0)
  return <div className="glass-card p-5 lg:p-6">
    <PanelHeading title="Remediation progress" detail="Advisory lifecycle, unassigned work and advisories left open."
      action={<button type="button" onClick={onManage} className="inline-flex items-center gap-1 text-xs font-medium text-eagle-400 hover:text-eagle-300">Manage advisories <ArrowRight className="h-3.5 w-3.5" /></button>} />
    {loading ? <div className="h-3 animate-pulse rounded-full bg-dark-700/50" /> : !remediation ? <p className="py-8 text-center text-sm text-dark-400">Advisory status data unavailable.</p> : <>
      <div className="flex h-2.5 gap-px overflow-hidden rounded-full bg-dark-700/50" role="img" aria-label={`${fmt(total)} advisories by lifecycle status`}>
        {STATUSES.map(status => counts[status.id] > 0 && <span key={status.id} className={`${status.color} transition-[width] duration-700 ease-out`} style={{ width: `${counts[status.id] / (total || 1) * 100}%` }} title={`${status.label}: ${fmt(counts[status.id])}`} />)}
      </div>
      {/* one row: the four statuses, then unassigned work and advisories left open (past SLA alerts are in Resolution SLA, the same rule and list) */}
      <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
        {STATUSES.map(status => <Link key={status.id} to={dashboardHref('/advisories', { status: status.id }, tenantId)} className="rounded-md border border-dark-700/50 px-3 py-2.5 transition-colors hover:border-dark-600 hover:bg-dark-900">
          <span className="inline-flex items-center gap-2 text-sm font-semibold text-dark-200"><span className={`h-2.5 w-2.5 rounded-sm ${status.color}`} />{status.label}</span>
          <span className={`mt-1 block font-display text-2xl font-semibold tabular-nums ${status.text}`}>{fmt(counts[status.id])}</span>
        </Link>)}
        <Link to={dashboardHref('/advisories', { assigned_to: 'none' }, tenantId)} className="rounded-md border border-dark-700/50 px-3 py-2.5 transition-colors hover:border-dark-600 hover:bg-dark-900"
          title="Advisories not resolved and assigned to no one">
          <span className="text-sm font-semibold text-dark-200">Unassigned</span>
          <span className="mt-1 block font-display text-2xl font-semibold tabular-nums text-dark-100">{fmt(remediation.unassigned)}</span>
        </Link>
        <div className="rounded-md border border-dark-700/50 px-3 py-2.5" title="Open advisories created more than 72 hours ago">
          <span className="text-sm font-semibold text-dark-200">Open over 72 h</span>
          <span className={`mt-1 block font-display text-2xl font-semibold tabular-nums ${remediation.advisories_open_over_72h > 0 ? 'text-amber-400' : 'text-dark-100'}`}>{fmt(remediation.advisories_open_over_72h)}</span>
        </div>
      </div>
    </>}
  </div>
}

// The posture trend is in the Security posture card at the top of the dashboard.
export default function RemediationAndTrend({ remediation, fixTime, loading, onManage, tenantId }) {
  return <section aria-labelledby="remediation-trend-title">
    <SectionHeader id="remediation-trend-title" title="Remediation" className="mb-4"
      description="Follow-through on known risks: fix times, advisory progress and work past its SLA." />
    {/* full-width cards, one above the other */}
    <div className="space-y-4">
      <FixTimeCard fixTime={fixTime} loading={loading} tenantId={tenantId} />
      <RemediationProgress remediation={remediation} loading={loading} onManage={onManage} tenantId={tenantId} />
    </div>
  </section>
}
