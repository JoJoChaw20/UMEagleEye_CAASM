import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import PanelHeading from '../ui/PanelHeading'
import client from '../../api/client'
import { dashboardHref } from './dashboardUtils'

// Inventory check: what UMEagleEye sees against what connected tools list (GET /sources/summary,
// workers/src/services/sourceChecks.ts). Each count opens the Inventory list it counts. Hidden until a
// tool is connected (Integrations, Tenant Superadmin).
export default function InventoryCheckCard({ tenantId }) {
  const [s, setS] = useState(null)
  useEffect(() => {
    let live = true
    client.get('/sources/summary', { params: tenantId ? { tenant_id: tenantId } : {} })
      .then((r) => { if (live) setS(r.data) }).catch(() => { if (live) setS(null) })
    return () => { live = false }
  }, [tenantId])
  if (!s || !s.integrations) return null

  const items = [
    { key: 'retired_active', label: 'Retired but active', hint: 'a tool lists it as retired or lost, still seen', n: s.checks.retired_active, tone: 'text-red-400' },
    { key: 'not_in_register', label: 'Not in any register', hint: 'seen, but no connected tool lists it', n: s.checks.not_in_register, tone: 'text-amber-400' },
    { key: 'no_agent', label: 'Listed in use, no agent', hint: 'computers without the EagleEye agent', n: s.checks.no_agent, tone: 'text-amber-400' },
    { key: 'not_seen', label: 'Listed in use, not seen 30 days', hint: 'matched before, quiet since', n: s.checks.not_seen, tone: 'text-dark-200' },
  ]
  return (
    <div className="glass-card p-5 lg:p-6">
      <PanelHeading title="Inventory check" detail="What UMEagleEye sees, checked against the tools you connected." />
      <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1">
        <span>
          <span className="font-display text-2xl font-semibold tabular-nums text-dark-100">{s.confirmed_percent ?? 0}%</span>
          <span className="ml-1.5 text-xs text-dark-400">of assets confirmed by a connected tool ({s.confirmed} of {s.assets})</span>
        </span>
        <Link to={dashboardHref('/inventory', { scope: 'listed' }, tenantId)} className="text-xs text-eagle-400 hover:text-eagle-300">
          {s.listed_only.total} listed only (not seen by UMEagleEye)
        </Link>
      </div>
      <ul className="mt-4 grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
        {items.map((i) => (
          <li key={i.key}>
            <Link to={dashboardHref('/inventory', { source_check: i.key }, tenantId)}
              className="block rounded-lg border border-dark-700/50 px-3 py-2 hover:border-eagle-500/40">
              <span className={`font-display text-xl font-semibold tabular-nums ${i.n ? i.tone : 'text-dark-400'}`}>{i.n}</span>
              <span className="ml-2 text-sm text-dark-200">{i.label}</span>
              <span className="block text-[11px] text-dark-500">{i.hint}</span>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  )
}
