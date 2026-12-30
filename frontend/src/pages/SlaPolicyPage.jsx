// SLA policy: a sub-page of Alerts (docs/plans/2026-12-21-iso27001-compliance-sla.md). The organisation's alert
// handling SLA written out as a SOC reads one: scope, the priority matrix with the response and resolution targets in
// force (backend lib/alertRank.ts, GET /tenants/:id/sla-policy), when the clocks start and stop, what counts as a
// breach, what UMEagleEye does about one, and the editable targets. Only what the product really does is stated.
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowLeft, BarChart3, BookOpen, Clock, Layers, Megaphone, ScrollText } from 'lucide-react'
import client from '../api/client'
import { useAuth } from '../context/AuthContext'
import TenantSelector from '../components/common/TenantSelector'
import FixTargetsCard from '../components/common/FixTargetsCard'
import { TIERS } from '../components/common/alertMeta'
import { hoursText } from '../utils/fixTime'

const t = (h) => (h == null ? '—' : hoursText(h))

// The priority matrix: why an alert gets each priority, with examples (the same rules as Detection rules)
const MATRIX = [
  { tier: 1, what: 'Possible compromise: threat intelligence seen on a device and rated high or critical.',
    examples: 'A computer looked up or connected to a listed domain or IP; a running program\'s file is listed malware; a device address or a public address of the organisation is on a blocklist.',
    resolution: (p) => t(p.compromise) },
  { tier: 2, what: 'Known exploited: a vulnerability attackers are exploiting (on CISA KEV, or a MyCERT advisory says so), in a package or a service, or a missing Windows update that fixes one.',
    examples: 'An internet-facing server with a KEV-listed CVE in its web server package.',
    resolution: (p) => `${t(p.kev_exposed)} internet-facing, ${t(p.kev)} internal` },
  { tier: 3, what: 'Fix by severity: other vulnerable packages, services and OS updates, risky set-ups, risky ports, computers below the security baseline.',
    examples: 'A database answering without a password; a computer below the baseline target; a high-severity CVE with no known exploitation.',
    resolution: (p) => `critical ${t(p.critical)}, high ${t(p.high)}, medium ${t(p.medium)}, low ${t(p.low)}` },
  { tier: 4, what: 'Review: new devices, configuration and version changes, other new ports, watched software, weaker threat-intel matches.',
    examples: 'A device seen for the first time; a hostname that changed; a low-confidence listing.',
    resolution: (p) => t(p.review) },
]

function Section({ icon: Icon, title, children }) {
  return (
    <section className="glass-card p-6 space-y-3">
      <h2 className="text-lg font-semibold text-dark-100 flex items-center gap-2"><Icon className="w-4 h-4 text-eagle-400" />{title}</h2>
      {children}
    </section>
  )
}

export default function SlaPolicyPage() {
  const { isPlatformSuperadmin, user } = useAuth()
  const [tenantFilter, setTenantFilter] = useState('')
  const tenantId = isPlatformSuperadmin ? tenantFilter : user?.tenantId
  const [policy, setPolicy] = useState(null)

  const load = useCallback(() => {
    if (!tenantId) { setPolicy(null); return }
    client.get(`/tenants/${tenantId}/sla-policy`).then((r) => setPolicy(r.data)).catch(() => setPolicy(null))
  }, [tenantId])
  useEffect(() => { load() }, [load])

  const p = policy?.effective ?? null
  const changed = policy?.last_changed

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between flex-wrap gap-3">
        <div>
          <Link to="/alerts" className="flex w-fit items-center gap-1 text-xs text-dark-400 hover:text-eagle-400"><ArrowLeft className="h-3.5 w-3.5" /> Alerts</Link>
          <h1 className="page-title mt-1">SLA policy</h1>
          <p className="text-dark-400 text-sm mt-1 max-w-3xl">
            How fast security alerts must be responded to and resolved, by priority. The targets below are the ones in force
            for {isPlatformSuperadmin ? 'the chosen organisation' : 'your organisation'}; the queue, Dashboard, notifications and reports follow them.
          </p>
          <p className="text-xs text-dark-500 mt-2">
            {!tenantId ? 'Choose an organisation to see its SLA.'
              : changed ? <>Last changed by <span className="text-dark-300">{changed.by ?? 'a former user'}</span> on {new Date(changed.at).toLocaleString()}.</>
              : policy ? 'Default targets in force: not changed by this organisation.' : ''}
            {' '}<Link to="/alerts/sla/performance" className="text-eagle-400 hover:underline">See how the SLA is kept</Link>
          </p>
        </div>
        {isPlatformSuperadmin && <TenantSelector value={tenantFilter} onChange={setTenantFilter} />}
      </div>

      <Section icon={ScrollText} title="1. Purpose and scope">
        <ul className="list-disc pl-5 text-sm text-dark-300 space-y-1">
          <li>Covers every alert UMEagleEye raises for the organisation's assets (<Link to="/alerts/rules" className="text-eagle-400 hover:underline">Detection rules</Link>), from scans, agents, threat intelligence and connected tools.</li>
          <li>Each alert gets a priority, P1 (most urgent) to P4, from what it is: the matrix below.</li>
          <li>Two targets apply to each alert. <b className="text-dark-100">Response</b>: a person acts on it (assigns it, starts work, comments on or closes it). <b className="text-dark-100">Resolution</b>: the problem is fixed and the alert is resolved.</li>
          <li>The Tenant Superadmin sets the targets (section 6). Analysts work the queue in priority order; within a priority, by risk.</li>
        </ul>
      </Section>

      <Section icon={Layers} title="2. Priority matrix">
        <div className="overflow-x-auto">
          <table className="w-full text-sm min-w-[720px]">
            <thead><tr className="text-xs text-dark-400 border-b border-dark-700/60">
              <th className="py-2 text-left font-medium">Priority</th><th className="py-2 text-left font-medium">Definition</th>
              <th className="py-2 text-left font-medium">Examples</th>
              <th className="py-2 text-left font-medium whitespace-nowrap">Response SLA</th><th className="py-2 text-left font-medium whitespace-nowrap">Resolution SLA</th>
            </tr></thead>
            <tbody>
              {MATRIX.map((m) => {
                const tier = TIERS[m.tier]
                return (
                  <tr key={m.tier} className="border-b border-dark-700/30 align-top">
                    <td className="py-2.5 pr-3"><span className={`inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded border font-semibold whitespace-nowrap ${tier.cls}`}>{tier.p}<span className="font-normal">{tier.label}</span></span></td>
                    <td className="py-2.5 pr-3 text-dark-200">{m.what}</td>
                    <td className="py-2.5 pr-3 text-dark-400">{m.examples}</td>
                    <td className="py-2.5 pr-3 text-accent-cyan whitespace-nowrap">{p ? t(p[`ack_p${m.tier}`]) : '—'}</td>
                    <td className="py-2.5 text-dark-100">{p ? m.resolution(p) : '—'}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </Section>

      <Section icon={Clock} title="3. Clocks, statuses and exclusions">
        <dl className="grid gap-3 text-sm md:grid-cols-2">
          <div><dt className="font-medium text-dark-100">Clock start</dt><dd className="text-dark-300">When the alert is first seen. If a closed alert reopens (the problem came back), both clocks start again and an earlier response no longer counts.</dd></div>
          <div><dt className="font-medium text-dark-100">Clock stop</dt><dd className="text-dark-300">Response: the first change a person makes to the alert. Resolution: the alert is resolved, by a person or by a later scan that no longer finds the problem.</dd></div>
          <div><dt className="font-medium text-dark-100">Within SLA · at risk · breached</dt><dd className="text-dark-300">At risk in the last quarter of a target's window; breached once the target has passed with the alert still open (or not yet responded to).</dd></div>
          <div><dt className="font-medium text-dark-100">Exclusions</dt><dd className="text-dark-300">False positives and accepted risk are decisions, not fixes: left out of resolution compliance. An alert closed automatically before anyone responded is left out of response compliance.</dd></div>
        </dl>
      </Section>

      <Section icon={Megaphone} title="4. Breaches: what UMEagleEye does">
        <ul className="list-disc pl-5 text-sm text-dark-300 space-y-1">
          <li>The alert shows <span className="text-red-400">SLA breached</span> or <span className="text-red-400">No response</span> in the queue, and the Alerts page lists every alert past its resolution target: <Link to="/alerts?view=overdue-fix" className="text-eagle-400 hover:underline">Fixes past SLA</Link> and <Link to="/alerts?view=overdue-review" className="text-eagle-400 hover:underline">Reviews past SLA</Link>.</li>
          <li>The notification bell shows the number of alerts past their resolution target, and of those with no response in time.</li>
          <li>The Dashboard's Resolution SLA card shows what is breached and due in 7 days, with the estimated work.</li>
          <li>SLA performance (with its 12-week trend) and the PDF reports (Reports) show breached alerts and SLA compliance.</li>
          <li>Escalating beyond UMEagleEye (to a manager, a provider or a regulator) is the organisation's own procedure.</li>
        </ul>
      </Section>

      <Section icon={BarChart3} title="5. Measures">
        <ul className="list-disc pl-5 text-sm text-dark-300 space-y-1">
          <li><b className="text-dark-100">SLA compliance</b>: the share of alerts resolved (or responded to) within their target, over 30 or 90 days.</li>
          <li><b className="text-dark-100">MTTA</b>, mean time to acknowledge, and <b className="text-dark-100">MTTR</b>, mean time to resolve: shown as medians, so one very old alert does not distort them.</li>
          <li>All of them per priority on <Link to="/alerts/sla/performance" className="text-eagle-400 hover:underline">SLA performance</Link>.</li>
        </ul>
      </Section>

      {tenantId
        ? <div><h2 className="sr-only">6. Targets</h2><FixTargetsCard tenantId={tenantId} onSaved={load} /></div>
        : <div className="glass-card p-6 text-sm text-dark-400">Choose an organisation above to see and set its targets.</div>}

      <Section icon={BookOpen} title="References">
        <p className="text-sm text-dark-400">
          Default resolution targets follow CISA BOD 22-01 (known exploited vulnerabilities within two weeks) and PCI DSS v4.0
          requirement 6.3.3 (critical patches within a month); response targets follow common SOC practice. The SLA supports
          BNM RMiT 10.18(b) (patch turnaround by severity) and ISO/IEC 27001:2022 controls A.8.8 and A.5.24–A.5.26
          (see <Link to="/compliance" className="text-eagle-400 hover:underline">Compliance</Link>).
        </p>
      </Section>
    </div>
  )
}
