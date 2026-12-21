/**
 * BNM RMiT at organisation level (the Frameworks page, RMiT tab): PURE rows over Measures (measures.ts).
 *
 * The device baseline (lib/baseline.ts, lib/rmitMap.ts) judges each computer; these rows show the requirements
 * that apply to the organisation, from figures UMEagleEye already holds. Paragraphs are cited from RMiT
 * (BNM/RH/PD 028-98, 25 September 2026) and paraphrased, never quoted. "App 12" rows come from the NACSA Code
 * of Practice, which binds only NCII entities; they are shown for every organisation as good practice.
 * Tested by rmitOrg.test.ts.
 */

import { RMIT_ISSUE } from '../rmitMap'
import {
  ASSESSMENT_DAYS, FEED_STALE_HOURS, MONTHLY_REPORT_DAYS, hoursSince, n, plural,
  type Framework, type FrameworkRow, type Measures,
} from './measures'

const days = (h: number) => Math.floor(h / 24)
/** Alert type names as the Alerts page shows them (frontend alertMeta.jsx) */
const TYPE_LABEL: Record<string, string> = {
  cve_detected: 'vulnerable packages', cti_match: 'threat-intel matches', new_device: 'new devices',
  os_patch_missing: 'OS updates missing', exposure: 'exposures', vulnerable_service: 'vulnerable services',
  security_baseline: 'below baseline', port_opened: 'ports opened', retired_active: 'retired but active',
}
const pct = (v: number | null) => (v == null ? '—' : `${v}%`)

/** "3 of 5 computers report through an agent" */
function agentCoverage(m: Measures) {
  const { computers, computers_with_agent } = m.assets
  return computers ? `${n(computers_with_agent)} of ${plural(computers, 'computer')} report through an agent` : 'No computers known yet'
}

const ROWS: FrameworkRow[] = [
  {
    id: 'inventory',
    ref: 'RMiT 11.3(h); App 12 §8.1.2',
    title: 'Technology asset inventory',
    asks: 'A central, automatically maintained inventory of technology assets: end-user devices, servers, network and other equipment.',
    rule: 'Needs attention when a computer has no agent, or a connected tool lists a device in use that UMEagleEye has not seen in 30 days.',
    link: '/inventory?scope=any&gap=no_agent',
    evaluate: (m) => {
      const noAgent = m.assets.computers - m.assets.computers_with_agent
      const tool = m.sources.tools
        ? `${pct(m.sources.confirmed_percent)} of assets also listed by a connected tool; ${plural(m.sources.listed_only, 'record')} listed only`
        : 'No asset register or cloud account connected (Integrations)'
      const issues = noAgent + m.sources.not_seen
      return {
        status: issues ? 'attention' : 'ok',
        figure: `${plural(m.assets.total, 'asset')} known · ${agentCoverage(m)}`,
        detail: [noAgent ? `${plural(noAgent, 'computer')} without an agent` : '', m.sources.not_seen ? `${n(m.sources.not_seen)} listed by a tool but not seen in 30 days` : '', tool]
          .filter(Boolean).join(' · '),
      }
    },
  },
  {
    id: 'owners',
    ref: 'App 12 §8.1.7',
    title: 'Every asset has an owner',
    asks: 'Each asset has a named owner responsible for its security, upkeep and incident reporting.',
    rule: 'Needs attention when an asset in My Assets has no owner.',
    link: '/inventory?scope=mine&gap=owner',
    evaluate: (m) => ({
      status: m.assets.my_assets_no_owner ? 'attention' : 'ok',
      figure: m.assets.my_assets
        ? `${n(m.assets.my_assets - m.assets.my_assets_no_owner)} of ${plural(m.assets.my_assets, 'asset')} in My Assets have an owner`
        : 'No assets in My Assets yet',
      detail: m.assets.my_assets_no_owner ? `${plural(m.assets.my_assets_no_owner, 'asset')} without an owner` : undefined,
    }),
  },
  {
    id: 'shadow_it',
    ref: 'RMiT 10.16',
    title: 'Shadow IT found and reduced',
    asks: 'Identify and reduce technology used without the organisation’s approval.',
    rule: 'Needs attention when a new device is waiting for review, or a computer or phone is missing from the connected asset register.',
    link: '/alerts?view=new_devices',
    evaluate: (m) => {
      const issues = m.new_devices_open + m.sources.not_in_register
      return {
        status: issues ? 'attention' : 'ok',
        figure: `${plural(m.new_devices_open, 'new device')} waiting for review`,
        detail: m.sources.tools
          ? `${plural(m.sources.not_in_register, 'device')} seen but not in any register`
          : 'Connect an asset register to also find devices that are on the network but not registered',
      }
    },
  },
  {
    id: 'disposal',
    ref: 'App 12 §8.1.8',
    title: 'Retired assets really retired',
    asks: 'Review the inventory when assets are decommissioned, including their ownership and status.',
    rule: 'Needs attention when a device marked retired, lost or disposed (in the asset register, or in the Inventory and seen after that) was seen in the last 7 days. Otherwise partial without a connected register.',
    link: '/inventory?scope=any&finding=retired_active',
    evaluate: (m) => m.sources.retired_active || m.sources.tools
      ? {
          status: m.sources.retired_active ? 'attention' : 'ok',
          figure: `${plural(m.sources.retired_active, 'device')} marked retired, lost or disposed but still active`,
        }
      : { status: 'partial', figure: 'No asset register connected', detail: 'Mark devices you retire in the Inventory (Status), or connect Snipe-IT or your asset spreadsheet (Integrations), to check them against what is on the network' },
  },
  {
    id: 'baseline',
    ref: 'RMiT 10.17(a)',
    title: 'Hardening baseline kept',
    asks: 'Keep a current security baseline for hardening each system. RMiT leaves the settings to the institution: here, the security baseline’s checks.',
    rule: 'Needs attention when the organisation’s baseline is below its target.',
    link: '/inventory?scope=any&gap=settings_issues',
    evaluate: (m) => {
      const b = m.baseline
      if (!b.assessed) return { status: 'partial', figure: 'No computer assessed yet', detail: 'Computers are assessed from their agent’s inventory' }
      return {
        status: (b.percent ?? 0) < b.target ? 'attention' : 'ok',
        figure: `${pct(b.percent)} of checks passed (target ${b.target}%) · ${n(b.at_target)} of ${plural(b.assessed, 'computer')} at target`,
        detail: b.weakest ? `Weakest requirement: ${b.weakest.title} (RMiT ${b.weakest.paras}), ${b.weakest.percent}%` : undefined,
      }
    },
  },
  {
    id: 'known_flaws',
    ref: 'RMiT 10.17(c), 10.18(a)',
    title: 'No known exploited flaws or end-of-life systems',
    asks: 'Systems must not run with known security vulnerabilities, on outdated platforms or on end-of-life technology; assess every asset for missing patches.',
    rule: 'Needs attention when an exploited vulnerability is open, or a computer runs an operating system out of support.',
    link: '/alerts?view=exploitable',
    evaluate: (m) => {
      const v = m.vulns
      return {
        status: v.exploited_open || v.unsupported_os ? 'attention' : 'ok',
        figure: `${plural(v.exploited_open, 'exploited vulnerability alert')} open · ${plural(v.unsupported_os, 'computer')} on an unsupported OS`,
        detail: `${plural(v.open_cve_alerts, 'vulnerable package')} open in all`,
      }
    },
  },
  {
    id: 'patch_turnaround',
    ref: 'RMiT 10.18(b)',
    title: 'Patch turnaround by severity',
    asks: 'Set the priority and turnaround time for deploying patches according to severity.',
    rule: 'Needs attention when an alert is past its fix-time target (Alert rules).',
    link: '/alerts?view=overdue',
    evaluate: (m) => ({
      status: m.fix.overdue ? 'attention' : 'ok',
      figure: `${plural(m.fix.overdue, 'alert')} overdue · ${n(m.fix.due_7d)} due in 7 days`,
      detail: m.fix.on_time_pct != null
        ? `${m.fix.on_time_pct}% fixed on time in the last 30 days (${plural(m.fix.on_time_resolved, 'alert')} resolved)`
        : 'No alert resolved in the last 30 days',
    }),
  },
  {
    id: 'sbom',
    ref: 'RMiT 10.15 (guidance)',
    title: 'Software bill of materials',
    asks: 'Consider an SBOM to find and keep watching vulnerabilities in third-party software components.',
    rule: 'Needs attention when a computer has no SBOM from the last 2 days.',
    link: '/sbom',
    evaluate: (m) => {
      const { computers, current } = m.sbom
      if (!computers) return { status: 'partial', figure: 'No computer with an agent yet' }
      return {
        status: current < computers ? 'attention' : 'ok',
        figure: `${n(current)} of ${plural(computers, 'computer')} with an up-to-date SBOM`,
        detail: current < computers ? `${plural(computers - current, 'computer')} without one from the last 2 days` : undefined,
      }
    },
  },
  {
    id: 'network_blueprint',
    ref: 'RMiT 10.41',
    title: 'Network design blueprint',
    asks: 'Keep a blueprint of every internal and external network connection, physical and logical, and the segmentation.',
    rule: 'Always partial: UMEagleEye maps what it measures, not the intended design or its segments.',
    link: '/network-map',
    evaluate: (m) => ({
      status: 'partial',
      figure: `${plural(m.networks.active, 'network')} mapped · ${n(m.networks.mapped_by_network_agent)} read from routers and switches by a network agent`,
      detail: 'Compare the Network page with your own design; zones and segmentation rules are not recorded here',
    }),
  },
  {
    id: 'threat_intel',
    ref: 'RMiT 11.10; App 5 C.4',
    title: 'Cyber threat intelligence',
    asks: 'Collect, analyse and evaluate threat information about your environment, from reputable threat intelligence services.',
    rule: `Needs attention when a source failed or has not loaded for ${FEED_STALE_HOURS} hours.`,
    link: '/threat-intel',
    evaluate: (m, now) => {
      const late = m.feeds.filter((f) => f.ok === false || hoursSince(f.last_ok_at, now) > FEED_STALE_HOURS)
      const current = m.feeds.filter((f) => !late.includes(f))
      const names = (fs: typeof m.feeds) => fs.map((f) => f.source).join(', ')
      return {
        status: late.length ? 'attention' : 'ok',
        figure: !late.length ? `${names(m.feeds)}: all current`
          : !current.length ? `No source loaded in the last ${FEED_STALE_HOURS} hours`
          : `${names(late)} not current; ${names(current)} current`,
        detail: late.length
          ? late.map((f) => `${f.source} last loaded ${f.last_ok_at ? `${days(hoursSince(f.last_ok_at, now)) || 'under 1'} day(s) ago` : 'never'}`).join(' · ')
          : 'Loaded every morning; MyCERT is the main source',
      }
    },
  },
  {
    id: 'endpoint_monitoring',
    ref: 'App 5 C.2(f)',
    title: 'Threats watched at endpoints',
    asks: 'Monitor for anomalies and threats, including at endpoints, with threat intelligence.',
    rule: 'Needs attention when a threat sighting is open. Partial when some computer agents have Threat sightings off.',
    link: '/threat-intel/matches',
    evaluate: (m) => {
      const s = m.sightings
      const coverage = s.host_agents ? `Threat sightings on for ${n(s.agents_on)} of ${plural(s.host_agents, 'computer agent')}` : 'No computer agents yet'
      if (s.open) return { status: 'attention', figure: `${plural(s.open, 'open threat sighting')}`, detail: coverage }
      return { status: s.host_agents && s.agents_on === s.host_agents ? 'ok' : 'partial', figure: 'No open threat sightings', detail: coverage }
    },
  },
  {
    id: 'vulnerability_assessment',
    ref: 'App 5 D.2',
    title: 'Quarterly vulnerability assessment',
    asks: 'Assess the internal and external network components of critical systems for vulnerabilities at least every quarter.',
    rule: `Needs attention when a network has had no full scan in ${ASSESSMENT_DAYS} days.`,
    link: '/discovery',
    evaluate: (m) => {
      const { active, not_assessed } = m.networks
      if (!active) return { status: 'partial', figure: 'No network reported by an agent yet' }
      return {
        status: not_assessed.length ? 'attention' : 'ok',
        figure: `${n(active - not_assessed.length)} of ${plural(active, 'network')} fully scanned in the last ${ASSESSMENT_DAYS} days`,
        detail: not_assessed.length ? `Not scanned: ${not_assessed.slice(0, 5).map((x) => x.subnet).join(', ')}${not_assessed.length > 5 ? ` and ${n(not_assessed.length - 5)} more` : ''}` : undefined,
      }
    },
  },
  {
    id: 'monthly_report',
    ref: 'App 5 C.3',
    title: 'Monthly threat assessment report',
    asks: 'A monthly report on cyber events, incidents and emerging threats.',
    rule: `Needs attention when no Monthly report was made in the last ${MONTHLY_REPORT_DAYS} days (one is made automatically on the 1st).`,
    link: '/reports',
    evaluate: (m, now) => {
      if (!m.monthly_report.checked) return { status: 'info', figure: 'Not checked here', detail: 'The Compliance page and Reports show when the last Monthly report was made' }
      const at = m.monthly_report.last_at
      const age = hoursSince(at, now)
      return {
        status: age <= MONTHLY_REPORT_DAYS * 24 ? 'ok' : 'attention',
        figure: at ? `Last Monthly report ${days(age) ? `${plural(days(age), 'day')} ago` : 'today'}` : 'No Monthly report yet',
        detail: 'Made automatically on the 1st of each month; Reports can make one at any time',
      }
    },
  },
  {
    id: 'time_to_respond',
    ref: 'App 12 §17.1.3(c)',
    title: 'Time to detect and respond',
    asks: 'Track how long it takes to detect and respond to security incidents.',
    rule: 'Shown, not judged: UMEagleEye measures the time from first seen to fixed, per kind of alert (once 10 are resolved).',
    link: '/alerts?view=closed',
    evaluate: (m) => {
      const reliable = m.fix.time_to_resolve.filter((t) => t.reliable)
      const hours = (h: number) => (h < 48 ? `${Math.round(h)} h` : `${Math.round(h / 24)} days`)
      return {
        status: 'info',
        figure: reliable.length
          ? reliable.slice(0, 3).map((t) => `${TYPE_LABEL[t.type] ?? t.type.replace(/_/g, ' ')}: ${hours(t.median_hours)}`).join(' · ')
          : 'Not enough resolved alerts yet (10 of a kind in 90 days)',
        detail: 'Median time from first seen to resolved, last 90 days',
      }
    },
  },
]

const OUTSIDE: Framework['outside'] = [
  { ref: '8, 9', title: 'Board and senior management oversight, technology risk management' },
  { ref: '10.4–10.14', title: 'Project management and system development' },
  { ref: '10.24–10.35', title: 'Data centres and service availability' },
  { ref: '10.44–10.45', title: 'Backup and recovery' },
  { ref: '10.46–10.52, App 7, 8, 10', title: 'Third-party service providers and cloud services' },
  { ref: '11.12–11.17', title: 'Incident response plans and cyber drills' },
  { ref: '11.18', title: 'Reporting incidents to BNM' },
  { ref: '12, App 3, App 11', title: 'Digital services and fraud detection' },
  { ref: '13, 14', title: 'Audits and external party assurance' },
  { ref: '15', title: 'Staff awareness and training' },
  { ref: 'App 5', title: 'DDoS protection, data loss prevention, a 24x7 SOC, penetration tests and red teaming' },
]

export const RMIT_ORG: Framework = {
  id: 'rmit',
  title: 'BNM RMiT',
  issue: RMIT_ISSUE,
  intro: 'The organisation-level requirements of Bank Negara Malaysia’s Risk Management in Technology that UMEagleEye can show evidence for, from live data. The device-level requirements are in the security baseline. This is evidence, not a compliance rating: RMiT binds BNM-regulated financial institutions and has no score.',
  rows: ROWS,
  outside: OUTSIDE,
}
