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
      <div className="mt-4 grid grid-cols-2 gap-2">
        {STATUSES.map(status => <Link key={status.id} to={dashboardHref('/advisories', { status: status.id }, tenantId)} className="rounded-md border border-transparent px-2.5 py-2 transition-colors hover:border-dark-700 hover:bg-dark-900">
          <span className="flex items-center justify-between gap-2"><span className="inline-flex items-center gap-2 text-xs text-dark-400"><span className={`h-2 w-2 rounded-sm ${status.color}`} />{status.label}</span><span className={`font-display text-base font-semibold tabular-nums ${status.text}`}>{fmt(counts[status.id])}</span></span>
        </Link>)}
      </div>
      <div className="mt-4 flex items-center justify-between border-t border-dark-700/50 pt-4">
        <Link to={dashboardHref('/advisories', { assigned_to: 'none' }, tenantId)} className="text-xs text-dark-400 hover:text-eagle-400"
          title="Advisories not resolved and assigned to no one">Unassigned: <span className="font-semibold text-dark-100">{fmt(remediation.unassigned)}</span></Link>
        {/* past SLA alerts are in Fix time & SLA (the same rule and list) */}
        <span className="text-xs text-dark-400" title="Open advisories created more than 72 hours ago">Open over 72 h: <span className={`font-semibold ${remediation.advisories_open_over_72h > 0 ? 'text-amber-400' : 'text-dark-100'}`}>{fmt(remediation.advisories_open_over_72h)}</span></span>
      </div>
    </>}
  </div>
}

// The posture trend is in the Security posture card at the top of the dashboard.
export default function RemediationAndTrend({ remediation, fixTime, loading, onManage, tenantId }) {
  return <section aria-labelledby="remediation-trend-title">
    <SectionHeader id="remediation-trend-title" title="Remediation" className="mb-4"
      description="Follow-through on known risks: fix times, advisory progress and work past its SLA." />
    <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-2">
      <FixTimeCard fixTime={fixTime} loading={loading} tenantId={tenantId} />
      <RemediationProgress remediation={remediation} loading={loading} onManage={onManage} tenantId={tenantId} />
    </div>
  </section>
}
