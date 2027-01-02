import { AlertTriangle, ArrowUpRight, CircleCheck, ListFilter } from 'lucide-react'
import { Link } from 'react-router-dom'
import { alertLabel, dueInfo, playbook, renderDetail, SevBadge, timeAgo } from '../common/alertMeta'
import { DueLabel } from '../common/triageViz'
import { dashboardHref, operationalTier, priorityContext } from './dashboardUtils'
import SectionHeader from '../ui/SectionHeader'

const tierStyle = {
  T1: 'border-red-500/40 bg-red-500/10 text-red-300',
  T2: 'border-orange-500/30 bg-orange-500/5 text-orange-400',
  T3: 'border-amber-500/30 bg-amber-500/5 text-amber-400',
  T4: 'border-dark-600 bg-dark-900 text-dark-300',
}

function itemHref(item, tenantId) {
  if (item.event_type === 'new_device' && item.asset?.asset_id) return dashboardHref(`/inventory/${encodeURIComponent(item.asset.asset_id)}`, {}, tenantId)
  return dashboardHref('/alerts', { event: item.event_id }, tenantId)
}

function Context({ item }) {
  const reasons = priorityContext(item)
  return reasons.length ? <div className="flex flex-wrap gap-1.5">
    {reasons.map(reason => <span key={reason} className="rounded-md border border-dark-700 bg-dark-900 px-2 py-0.5 text-[11px] text-dark-300">{reason}</span>)}
  </div> : <span className="text-xs text-dark-500">Risk score {Math.round(Number(item.priority_score ?? 0) % 1000)}</span>
}

export default function PriorityActionCentre({ actions, openCount, loading, available, tenantId }) {
  return (
    <section aria-labelledby="priority-actions-title">
      <SectionHeader id="priority-actions-title" title="Priority Action Centre" className="mb-4"
        description={openCount != null && actions.length ? `The ${actions.length} to do first, of ${Number(openCount).toLocaleString()} open alerts, by priority.` : 'Security issues requiring attention, prioritised by risk and operational impact.'}
        actions={<Link to={dashboardHref('/alerts', { sort: 'priority' }, tenantId)} className="btn-secondary">
          View all issues <ArrowUpRight className="h-4 w-4" />
        </Link>} />

      <div className="glass-card overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[1050px] text-left text-sm">
          <thead className="border-b border-dark-700 bg-dark-900/50 text-[11px] uppercase tracking-[0.06em] text-dark-400">
            <tr>
              <th className="px-5 py-3 font-medium">Priority</th>
              <th className="px-4 py-3 font-medium">Affected asset</th>
              <th className="px-4 py-3 font-medium">Security issue</th>
              <th className="px-4 py-3 font-medium">Risk context</th>
              <th className="px-4 py-3 font-medium">Device owner · assigned to</th>
              <th className="px-5 py-3 font-medium">Recommended action</th>
            </tr>
          </thead>
          {loading ? (
            <tbody><tr><td colSpan="6" className="px-5 py-10"><div className="space-y-3 animate-pulse">{[0, 1, 2].map(n => <div key={n} className="h-5 rounded bg-dark-700/50" />)}</div></td></tr></tbody>
          ) : !available ? (
            <tbody><tr><td colSpan="6" className="px-5 py-12 text-center text-sm text-dark-400">Priority data unavailable.</td></tr></tbody>
          ) : actions.length ? (
            <tbody className="divide-y divide-dark-700/50">
              {actions.map(item => {
                const tier = operationalTier(item)
                const action = item.recommended_action || playbook(item).text.split('\n')[0]
                const issue = `${alertLabel(item)} · ${renderDetail(item)}`
                // the alert's assignee, else the advisory's (the Advisories page assigns the advisory)
                const alertAssignee = item.assignee || item.assignees?.[0] || null
                const assignee = alertAssignee || item.advisory_assignee || null
                return (
                  <tr key={item.key} className="align-top transition-colors hover:bg-eagle-500/[0.04]">
                    <td className="px-5 py-4">
                      <span className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-semibold ${tierStyle[tier.id]}`}>
                        {tier.id === 'T1' && <AlertTriangle className="h-3.5 w-3.5" />}{tier.label}
                      </span>
                      {tier.id === 'T1' && <span className="mt-1 block text-xs text-dark-400">Possible compromise</span>}
                      {dueInfo(item) && <span className="mt-1 block"><DueLabel e={item} /></span>}
                    </td>
                    <td className="px-4 py-4">
                      <Link to={dashboardHref(`/inventory/${encodeURIComponent(item.asset?.asset_id ?? '')}`, {}, tenantId)} className="font-medium text-dark-50 hover:text-eagle-400">
                        {item.asset?.hostname || item.asset?.ip || 'Unknown asset'}
                      </Link>
                      <div className="mt-1 text-xs capitalize text-dark-500">{item.asset?.device_type || 'type unknown'}{item.asset?.ip && item.asset?.hostname ? ` · ${item.asset.ip}` : ''}</div>
                    </td>
                    <td className="px-4 py-4">
                      <div className="max-w-[240px] font-medium text-dark-100">{issue}</div>
                      <div className="mt-1 flex items-center gap-2"><SevBadge sev={item.severity} /><span className="text-xs text-dark-500">{timeAgo(item.first_seen)}</span></div>
                    </td>
                    <td className="px-4 py-4"><Context item={item} /></td>
                    <td className="px-4 py-4">
                      <div className={item.asset?.owner ? 'text-dark-200' : 'text-amber-400'} title="The device's owner, set in the Inventory">{item.asset?.owner || 'No device owner'}</div>
                      <div className="mt-1 text-xs text-dark-400" title={alertAssignee ? 'Assigned on the alert' : assignee ? 'Assigned on its advisory' : 'Neither the alert nor its advisory is assigned'}>
                        {assignee ? <>Assigned to <span className="font-medium text-dark-200">{assignee}</span>{!alertAssignee && <span className="text-dark-500"> (advisory)</span>}</> : 'Not assigned'}
                      </div>
                    </td>
                    <td className="px-5 py-4">
                      <p className="max-w-[280px] line-clamp-2 text-xs leading-relaxed text-dark-300" title={action}>{action}</p>
                      <Link to={item.advisory_id ? dashboardHref('/advisories', {}, tenantId) : itemHref(item, tenantId)} state={item.advisory_id ? { openAdvisoryId: item.advisory_id } : undefined} className="mt-2 inline-flex items-center gap-1 text-xs font-medium text-eagle-400 hover:underline">
                        {item.advisory_id ? 'Open advisory' : item.event_type === 'new_device' ? 'Open asset' : 'Open finding'} <ArrowUpRight className="h-3.5 w-3.5" />
                      </Link>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          ) : (
            <tbody><tr><td colSpan="6" className="px-5 py-14 text-center">
              <CircleCheck className="mx-auto h-8 w-8 text-accent-green" />
              <p className="mt-3 font-medium text-dark-200">No actionable open findings</p>
              <p className="mt-1 text-sm text-dark-500">New priorities will appear here when scans or threat intelligence identify them.</p>
            </td></tr></tbody>
          )}
        </table>
      </div>
      <div className="flex items-center gap-2 border-t border-dark-700/50 px-5 py-3 text-xs text-dark-500">
        <ListFilter className="h-3.5 w-3.5 flex-shrink-0" />P1 Compromise: high or critical threat intelligence seen on a host (a possible compromise, not a confirmed one). P2 Exploited: a flaw attackers are using (CISA KEV, a MyCERT advisory, a Windows update Microsoft marks exploited) or known malware. P3 Fix: other vulnerabilities and exposures. P4 Review: changes and new devices.
      </div>
      </div>
    </section>
  )
}
