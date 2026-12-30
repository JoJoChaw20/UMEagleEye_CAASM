import { useNavigate } from 'react-router-dom'
import { ArrowUpRight, CircleCheck } from 'lucide-react'
import SectionHeader from '../ui/SectionHeader'
import PanelHeading from '../ui/PanelHeading'
import BaselineCard from './BaselineCard'
import { dashboardHref } from './dashboardUtils'
import { FINDING_KEYS, FINDING_META, findingHref } from '../assets/findingsMeta'

const fmt = value => Number(value ?? 0).toLocaleString()


function GapRow({ label, definition, count, onClick, warning = false }) {
  return <button type="button" onClick={onClick} className="group flex w-full items-center justify-between gap-3 rounded-lg px-2 py-3 text-left transition-colors hover:bg-eagle-500/[0.05]">
    <span className="min-w-0"><span className="block text-sm font-medium text-dark-200 group-hover:text-eagle-400">{label}</span><span className="mt-1 block text-xs text-dark-500">{definition}</span></span>
    <span className="flex flex-shrink-0 items-center gap-2"><span className={`font-display text-xl font-semibold tabular-nums ${warning && count > 0 ? 'text-amber-400' : 'text-dark-100'}`}>{fmt(count)}</span><ArrowUpRight className="h-4 w-4 text-dark-500 transition-colors group-hover:text-eagle-400" /></span>
  </button>
}

// The detail below the top of the dashboard (the device types and membership are in Asset estate):
// the security baseline, and every coverage and monitoring finding with its definition.
export default function AssetVisibility({ summary, sources: listed, findings, loading, onInventory, tenantId }) {
  const navigate = useNavigate()
  const surface = summary?.attack_surface
  const hygiene = summary?.hygiene
  const coverage = summary?.coverage
  // Coverage findings (GET /assets/findings, loaded by the page): the same counts and definitions as the
  // Inventory bar and the reports; each opens its list. listed (GET /sources/summary): what connected
  // tools list that UMEagleEye has not seen.
  const findingRows = FINDING_KEYS
    // Not in any register means something only once a register or spreadsheet is connected
    .filter((k) => k !== 'not_in_register' || findings?.register_connected)
    .map((k) => ({ label: FINDING_META[k].label, definition: FINDING_META[k].definition, count: findings?.counts?.[k], warning: k === 'retired_active', onClick: () => navigate(findingHref(k, tenantId)) }))
  // Not coverage findings, but where monitoring is incomplete (agents reporting: Data health, at the top)
  const others = [
    { label: 'Missing SBOM', definition: 'Servers and workstations without software inventory', count: hygiene?.no_sbom?.count, onClick: () => navigate(dashboardHref('/inventory', { gap: 'no_sbom' }, tenantId)) },
    { label: 'Security settings below standard', definition: 'Computers below the security-baseline target, and phones failing a phone security check', count: coverage?.settings_issues ?? coverage?.posture?.machines_with_failures, onClick: () => navigate(dashboardHref('/inventory', { gap: 'settings_issues' }, tenantId)) },
    { label: 'Network devices without SNMP management', definition: 'Known routers and switches without SNMP system data', count: surface?.network_devices_unmanaged, onClick: () => onInventory({ gap: 'no_snmp' }) },
  ]
  const confirmed = findings?.confirmed

  return (
    <section aria-labelledby="asset-visibility-title">
      <SectionHeader id="asset-visibility-title" title="Security baseline & coverage" className="mb-4"
        description="How well computers are configured, and where monitoring or ownership is incomplete." />
      {/* full-width cards, one above the other, each laid out across */}
      <div className="space-y-4">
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
