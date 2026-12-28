// Detection rules: a sub-page of Alerts. What UMEagleEye raises an alert for, each rule with a stable ID, the
// priority it gets (P1-P4, workers/src/lib/alertRank.ts tiers), where it comes from, how it closes and the
// estimated work. The SLA itself (priorities, response and resolution targets) is on SLA policy (SlaPolicyPage.jsx);
// the security baseline's own target, which its rule reads, is edited here.
import { Fragment, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowLeft, ListChecks } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import BaselineTargetCard from '../components/common/BaselineTargetCard'
import { EVENT_TYPE_LABELS, TYPE_GROUPS, TIERS } from '../components/common/alertMeta'

// Per rule: its ID, the priority it gets (and when it gets a higher one), where it comes from, how it closes, and the
// estimated work to close one (workers/src/lib/alertRank.ts EFFORT_HOURS).
const AUTO = 'Closes itself when a later scan or upload no longer finds it'
const PERSON = 'Closed by a person'
const RULES = {
  cve_detected: { id: 'UEE-VUL-01', tier: 3, raised: 'P2 when a CVE in it is exploited (CISA KEV or MyCERT)', from: 'The computer\'s agent: its software list (SBOM) checked for known CVEs', closes: AUTO, work: 'Update the package: 30 min' },
  vulnerable_service: { id: 'UEE-VUL-02', tier: 3, raised: 'P2 when exploited', from: 'Active scans: a service\'s version from its banner, checked against NVD', closes: AUTO, work: 'Upgrade the service: 1 h' },
  os_patch_missing: { id: 'UEE-VUL-03', tier: 3, raised: 'P2 when a missing update fixes an exploited flaw', from: 'The computer\'s agent: its Windows build against Microsoft\'s monthly fixes; on Linux, the updates its distribution\'s security channel has waiting', closes: AUTO, work: 'Install the updates, with a restart: 1 h' },
  cti_match: { id: 'UEE-THR-01', tier: 1, raised: 'P4 for a weak match (low confidence, package by name only, unconfirmed public address) or watched software; P3 for a program a MyCERT advisory names in an out-of-date version (P2 when MyCERT says it is exploited)', from: 'Threat intelligence (feeds and your events) against device addresses and names, installed software and packages, and the organisation\'s public addresses; MyCERT advisories\' affected versions against installed Windows and macOS programs', closes: AUTO, work: 'Investigate: 4 h; a weak match is reviewed: 15 min; an out-of-date program updated: 30 min' },
  cti_sighting: { id: 'UEE-THR-02', tier: 1, from: 'The computer\'s agent: its DNS look-ups, connections and running programs against the threat list, on the computer', closes: PERSON, work: 'Investigate: 4 h' },
  exposure: { id: 'UEE-EXP-01', tier: 3, from: 'Active scans: what a port answers (Telnet, a database without a password, RDP, TLS…)', closes: AUTO, work: 'Fix the setting or close the port: 30 min' },
  port_opened: { id: 'UEE-EXP-02', tier: 4, raised: 'P3 for a risky port (RDP, SMB, Telnet, databases…)', from: 'Scans and the drift audit: a port not in the device\'s baseline', closes: PERSON, work: 'Risky port 30 min; other ports reviewed: 15 min' },
  security_baseline: { id: 'UEE-EXP-03', tier: 3, from: 'The computer\'s agent: its security settings, checked against the baseline aligned with BNM RMiT (settings from the CIS Benchmarks) and the target below', closes: AUTO, work: 'Harden the computer\'s settings: 2 h' },
  config_change: { id: 'UEE-CHG-01', tier: 4, from: 'The drift audit (every 6 hours and after scans): against the device\'s baseline', closes: PERSON, work: 'Review: 15 min' },
  version_downgrade: { id: 'UEE-CHG-02', tier: 4, from: 'The drift audit', closes: PERSON, work: 'Review: 15 min' },
  new_device: { id: 'UEE-DEV-01', tier: 4, from: 'Scans and passive listening: a device seen for the first time', closes: PERSON, work: 'Review: 15 min' },
  retired_active: { id: 'UEE-DEV-02', tier: 4, from: 'A connected asset register (Snipe-IT or your spreadsheet) lists the device as retired, disposed of, lost or stolen, or a person marked it so in the Inventory, and scans or its agent saw it in the last 7 days (after the marking)', closes: PERSON, work: 'Review: 15 min' },
}

export default function AlertRulesPage() {
  const { isPlatformSuperadmin, user } = useAuth()
  const [tenantFilter, setTenantFilter] = useState('')
  const tenantId = isPlatformSuperadmin ? tenantFilter : user?.tenantId

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          {/* a block of its own: .page-title is inline-flex and would sit beside it */}
          <Link to="/alerts" className="flex w-fit items-center gap-1 text-xs text-dark-400 hover:text-eagle-400"><ArrowLeft className="h-3.5 w-3.5" /> Alerts</Link>
          <h1 className="page-title mt-1">Detection rules</h1>
          <p className="text-dark-400 text-sm mt-1 max-w-3xl">
            What UMEagleEye raises an alert for, the priority each gets, where it comes from and how it closes.
            The response and resolution targets for each priority are in the <Link to="/alerts/sla" className="text-eagle-400 hover:underline">SLA policy</Link>.
          </p>
        </div>
        {isPlatformSuperadmin && <TenantSelector value={tenantFilter} onChange={setTenantFilter} />}
      </div>

      <div className="glass-card p-6 space-y-3">
        <h3 className="text-lg font-semibold text-dark-100 flex items-center gap-2"><ListChecks className="w-4 h-4 text-eagle-400" /> Rules</h3>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[68rem] table-fixed text-sm">
            {/* Fixed widths: the long text columns share the rest, so one long entry can't squeeze the others. */}
            <colgroup>
              <col className="w-[7.5rem]" /><col className="w-[11rem]" /><col className="w-[12rem]" />
              <col /><col /><col className="w-[11rem]" /><col className="w-[14rem]" />
            </colgroup>
            <thead><tr className="text-xs text-dark-400 border-b border-dark-700/60">
              <th className="py-2 text-left font-medium">Rule</th><th className="py-2 text-left font-medium">Alert</th>
              <th className="py-2 text-left font-medium">Priority</th><th className="py-2 text-left font-medium">When</th>
              <th className="py-2 text-left font-medium">Comes from</th><th className="py-2 text-left font-medium">Closes</th>
              <th className="py-2 text-left font-medium">Estimated work</th>
            </tr></thead>
            <tbody>
              {TYPE_GROUPS.map((g) => (
                <Fragment key={g.label}>
                  <tr><td colSpan={7} className="pt-3 pb-1 text-xs font-semibold uppercase tracking-wide text-dark-500">{g.label}</td></tr>
                  {Object.entries(g.types).map(([type, when]) => {
                    const r = RULES[type]
                    const t = r ? TIERS[r.tier] : null
                    return (
                      <tr key={type} className="border-b border-dark-700/30 align-top">
                        <td className="py-2 pr-3 font-mono text-xs text-dark-300 whitespace-nowrap">{r?.id ?? '—'}</td>
                        <td className="py-2 pr-3 text-dark-100">{EVENT_TYPE_LABELS[type] ?? type}</td>
                        <td className="py-2 pr-3">
                          {t && <span className={`inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded border font-semibold whitespace-nowrap ${t.cls}`}>{t.p}<span className="font-normal">{t.label}</span></span>}
                          {r?.raised && <p className="mt-1 text-[11px] text-dark-500">{r.raised}</p>}
                        </td>
                        <td className="py-2 pr-3 text-dark-300">{when}</td>
                        <td className="py-2 pr-3 text-dark-400">{r?.from ?? '—'}</td>
                        <td className="py-2 pr-3 text-dark-400">{r?.closes ?? '—'}</td>
                        <td className="py-2 text-dark-400">{r?.work ?? '—'}</td>
                      </tr>
                    )
                  })}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
        <p className="text-xs text-dark-500">A closed alert reopens if the problem comes back, and its SLA clocks restart. Within a priority, alerts are ordered by risk: CVSS, exploit chance (EPSS), the device's importance, internet-facing.</p>
      </div>

      {tenantId ? <BaselineTargetCard tenantId={tenantId} /> : <div className="glass-card p-6 text-sm text-dark-400">Choose a tenant above to see its security baseline target.</div>}
    </div>
  )
}
