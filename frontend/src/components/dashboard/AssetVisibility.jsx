import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ArrowRight, ArrowUpRight, CircleCheck } from 'lucide-react'
import SectionHeader from '../ui/SectionHeader'
import PanelHeading from '../ui/PanelHeading'
import BaselineCard from './BaselineCard'
import client from '../../api/client'
import { dashboardHref } from './dashboardUtils'
import { FINDING_KEYS, FINDING_META, findingHref } from '../assets/findingsMeta'

const TYPE_META = {
  workstation: { label: 'Workstations', color: 'bg-series-1' },
  server: { label: 'Servers', color: 'bg-series-3' },
  network: { label: 'Network', color: 'bg-series-2' },
  iot: { label: 'IoT', color: 'bg-series-5' },
  mobile: { label: 'Mobile', color: 'bg-series-6' },
  unknown: { label: 'Unknown', color: 'bg-series-4' },
}
const fmt = value => Number(value ?? 0).toLocaleString()


function GapRow({ label, definition, count, onClick, warning = false }) {
  return <button type="button" onClick={onClick} className="group flex w-full items-center justify-between gap-3 rounded-lg px-2 py-3 text-left transition-colors hover:bg-eagle-500/[0.05]">
    <span className="min-w-0"><span className="block text-sm font-medium text-dark-200 group-hover:text-eagle-400">{label}</span><span className="mt-1 block text-xs text-dark-500">{definition}</span></span>
    <span className="flex flex-shrink-0 items-center gap-2"><span className={`font-display text-xl font-semibold tabular-nums ${warning && count > 0 ? 'text-amber-400' : 'text-dark-100'}`}>{fmt(count)}</span><ArrowUpRight className="h-4 w-4 text-dark-500 transition-colors group-hover:text-eagle-400" /></span>
  </button>
}

export default function AssetVisibility({ summary, sources: listed, loading, onInventory, onAgents, tenantId }) {
  const navigate = useNavigate()
  const surface = summary?.attack_surface
  const mix = surface?.device_mix
  const total = summary?.overview?.known_assets
  const max = Math.max(1, ...Object.values(mix ?? {}).map(Number))
  const hygiene = summary?.hygiene
  const coverage = summary?.coverage
  const collection = summary?.collection
  // Coverage findings (GET /assets/findings): the same counts and definitions as the Inventory bar and
  // the reports; each opens its list. listed (GET /sources/summary, loaded by the page): what connected
  // tools list that UMEagleEye has not seen.
  const [findings, setFindings] = useState(null)
  useEffect(() => {
    let live = true
    const params = tenantId ? { tenant_id: tenantId } : {}
    client.get('/assets/findings', { params }).then((r) => { if (live) setFindings(r.data) }).catch(() => { if (live) setFindings(null) })
    return () => { live = false }
  }, [tenantId])
  const findingRows = FINDING_KEYS
    // Not in any register means something only once a register or spreadsheet is connected
    .filter((k) => k !== 'not_in_register' || findings?.register_connected)
    .map((k) => ({ label: FINDING_META[k].label, definition: FINDING_META[k].definition, count: findings?.counts?.[k], warning: k === 'retired_active', onClick: () => navigate(findingHref(k, tenantId)) }))
  // Not coverage findings, but where monitoring is incomplete
  const others = [
    { label: 'Missing SBOM', definition: 'Servers and workstations without software inventory', count: hygiene?.no_sbom?.count, onClick: () => navigate(dashboardHref('/inventory', { gap: 'no_sbom' }, tenantId)) },
    { label: 'Security settings below standard', definition: 'Computers below the security-baseline target, and phones failing a phone security check', count: coverage?.settings_issues ?? coverage?.posture?.machines_with_failures, onClick: () => navigate(dashboardHref('/inventory', { gap: 'settings_issues' }, tenantId)) },
    { label: 'Offline or degraded agents', definition: 'Agent heartbeats indicate interrupted monitoring', count: (collection?.agents_offline ?? 0) + (collection?.agents_degraded ?? 0), onClick: onAgents ?? undefined },
    { label: 'Network devices without SNMP management', definition: 'Known routers and switches without SNMP system data', count: surface?.network_devices_unmanaged, onClick: () => onInventory({ gap: 'no_snmp' }) },
  ]
  const confirmed = findings?.confirmed

  return (
    <section aria-labelledby="asset-visibility-title">
      <SectionHeader id="asset-visibility-title" title="Asset visibility & coverage" className="mb-4"
        description="What is in the environment, how well its computers are configured, and where monitoring or ownership is incomplete." />
      {/* full-width cards, one above the other, each laid out across */}
      <div className="space-y-4">
        <div className="glass-card p-5 lg:p-6">
          <PanelHeading title="Asset landscape" detail={total == null ? 'Known asset records' : `${fmt(total)} unique asset records · ${fmt(summary?.overview?.new_assets_7d)} newly discovered in 7 days`} />
          {loading ? <div className="space-y-4 animate-pulse">{[0,1,2,3].map(n => <div key={n} className="h-7 rounded bg-dark-700/50" />)}</div>
            : !mix ? <p className="py-8 text-center text-sm text-dark-400">Asset distribution unavailable.</p>
              : <div>
                <div className="grid grid-cols-1 gap-x-8 gap-y-3.5 sm:grid-cols-2 xl:grid-cols-3">
                {Object.entries(mix).filter(([, count]) => count > 0).sort((a,b) => b[1] - a[1]).map(([type,count]) => {
                  const meta = TYPE_META[type] ?? { label: type, color: 'bg-dark-400' }
                  return <button key={type} type="button" onClick={() => onInventory({ device_type: type })} className="group w-full rounded text-left">
                    <span className="mb-1.5 flex items-center justify-between gap-3 text-sm"><span className="inline-flex items-center gap-2 text-dark-200 group-hover:text-eagle-400"><span className={`h-2 w-2 rounded-sm ${meta.color}`} />{meta.label}</span><span className="tabular-nums text-dark-100">{fmt(count)}</span></span>
                    <span className="block h-1.5 overflow-hidden rounded-full bg-dark-700/60"><span className={`block h-full rounded-full ${meta.color} transition-[width] duration-700 ease-out`} style={{ width: `${Math.max(1, Number(count) / max * 100)}%` }} /></span>
                  </button>
                })}
                </div>
                {!total && <div className="flex flex-col items-center gap-3 py-6 text-center">
                  <span aria-hidden="true" className="flex w-24 items-center"><span className="trace-line" /><span className="trace-node" /></span>
                  <p className="text-sm text-dark-300">No known assets yet.</p>
                  <p className="max-w-xs text-xs text-dark-500">Run a discovery scan from an agent, or add assets by hand in the Inventory.</p>
                  <button type="button" onClick={() => navigate('/discovery')} className="btn-secondary mt-1">Start discovery <ArrowRight className="h-4 w-4" /></button>
                </div>}
                <p className="pt-4 text-xs text-dark-500">Each bar is a device-type count. Asset totals use unique inventory records.</p>
              </div>}
        </div>

        <BaselineCard baseline={summary?.security_baseline} loading={loading} tenantId={tenantId} />

        <div className="glass-card p-5 lg:p-6">
          <PanelHeading title="Coverage findings"
            detail={confirmed?.total ? `${confirmed.percent ?? 0}% of My Assets confirmed by two or more sources (${fmt(confirmed.count)} of ${fmt(confirmed.total)})` : 'Each count opens its list; the Inventory and the reports use the same definitions.'} />
          {loading && !findings ? <div className="space-y-4 animate-pulse">{[0,1,2,3].map(n => <div key={n} className="h-10 rounded bg-dark-700/50" />)}</div>
            : !findings ? <p className="py-8 text-center text-sm text-dark-400">Coverage findings unavailable.</p>
              : <div className="grid grid-cols-1 gap-x-8 lg:grid-cols-2">
                <div className="-mx-2 divide-y divide-dark-700/50">
                  <p className="px-2 pb-1 text-[11px] uppercase tracking-wide text-dark-500">Coverage</p>
                  {findingRows.filter((r) => Number(r.count ?? 0) > 0).map(r => <GapRow key={r.label} {...r} />)}
                  {findingRows.every(r => Number(r.count ?? 0) === 0) && <div className="px-2 py-4 text-sm text-accent-green"><CircleCheck className="mr-2 inline h-4 w-4" />No coverage findings.</div>}
                  {listed?.integrations > 0 && listed.listed_only.total > 0 && (
                    <GapRow label="Listed only" definition="Listed by your connected tools and spreadsheets, not seen by UMEagleEye yet" count={listed.listed_only.total}
                      onClick={() => navigate(dashboardHref('/inventory', { scope: 'listed' }, tenantId))} />
                  )}
                </div>
                <div className="-mx-2 divide-y divide-dark-700/50">
                  <p className="px-2 pb-1 pt-4 text-[11px] uppercase tracking-wide text-dark-500 lg:pt-0">Monitoring</p>
                  {summary && others.filter((r) => Number(r.count ?? 0) > 0).map(r => <GapRow key={r.label} {...r} />)}
                  {summary && others.every((r) => Number(r.count ?? 0) === 0) && <div className="px-2 py-4 text-sm text-accent-green"><CircleCheck className="mr-2 inline h-4 w-4" />Monitoring is complete.</div>}
                </div>
              </div>}
        </div>
      </div>
    </section>
  )
}
