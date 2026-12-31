/**
 * ISO/IEC 27001:2022 on the Frameworks page (docs/plans/2026-12-21-iso27001-compliance-sla.md): PURE rows over
 * Measures (measures.ts).
 *
 * The standard has the ISMS clauses 4-10 and Annex A, 93 controls in four themes (5 Organisational, 6 People,
 * 7 Physical, 8 Technological). Certification is an auditor's decision against the organisation's own risk
 * assessment and Statement of Applicability, so these rows only show what UMEagleEye can evidence for the
 * technical controls, from live data; the rest is listed as outside. Controls are cited by number with our own
 * short titles, and what they ask is paraphrased, never quoted (the standard is copyrighted). Numbers checked
 * against public Annex A listings on 21 Dec 2026. Tested by iso27001.test.ts.
 */

import {
  ASSESSMENT_DAYS, FEED_STALE_HOURS, MONTHLY_REPORT_DAYS, hoursSince, n, plural,
  type Framework, type FrameworkRow, type Measures,
} from './measures'

const pct = (v: number | null | undefined) => (v == null ? '—' : `${v}%`)
const below = (m: Measures, group: string) => {
  const v = m.baseline.groups[group]
  return v != null && v < m.baseline.target
}
/** "Endpoint protection: 82% of checks passed (target 95%)" across computers */
const groupFigure = (m: Measures, group: string, label: string) =>
  m.baseline.groups[group] == null ? `${label}: no computer judged yet` : `${label}: ${pct(m.baseline.groups[group])} of checks passed (target ${m.baseline.target}%)`
/** Status of a row judged by baseline groups: partial until one is judged, attention when any is below target */
const groupsStatus = (m: Measures, groups: string[]) =>
  groups.every((g) => m.baseline.groups[g] == null) ? 'partial' as const : groups.some((g) => below(m, g)) ? 'attention' as const : 'ok' as const

const ROWS: FrameworkRow[] = [
  {
    id: 'iso_inventory',
    ref: 'A.5.9',
    controls: ['5.9'],
    title: 'Inventory of assets, each with an owner',
    asks: 'Keep an inventory of information and the assets that hold or process it, accurate and current, and give each asset an owner.',
    rule: 'Needs attention when a computer has no agent, an asset in My Assets has no owner, or a connected tool lists a device that UMEagleEye has not seen in 30 days.',
    link: '/inventory?scope=any&gap=no_agent',
    evaluate: (m) => {
      const a = m.assets
      const noAgent = a.computers - a.computers_with_agent
      const issues = noAgent + a.my_assets_no_owner + m.sources.not_seen
      return {
        status: issues ? 'attention' : 'ok',
        figure: `${plural(a.total, 'asset')} known · ${n(a.computers_with_agent)} of ${plural(a.computers, 'computer')} report through an agent · ${n(a.my_assets - a.my_assets_no_owner)} of ${n(a.my_assets)} in My Assets have an owner`,
        detail: [
          noAgent ? `${plural(noAgent, 'computer')} without an agent` : '',
          a.my_assets_no_owner ? `${plural(a.my_assets_no_owner, 'asset')} without an owner` : '',
          m.sources.not_seen ? `${n(m.sources.not_seen)} listed by a tool but not seen in 30 days` : '',
          m.sources.tools ? '' : 'No asset register or cloud account connected (Integrations)',
        ].filter(Boolean).join(' · ') || undefined,
      }
    },
  },
  {
    id: 'iso_classification',
    ref: 'A.5.12',
    controls: ['5.12'],
    title: 'Assets classified by importance and data held',
    asks: 'Classify information by its needs for confidentiality, integrity and availability, and by what the organisation requires.',
    rule: 'Needs attention while UMEagleEye has personal-data suggestions waiting for review. Partial while some assets in My Assets keep an automatic importance level, or no system is marked as holding personal data: classification is a person\'s decision.',
    link: '/inventory',
    evaluate: (m) => {
      const a = m.assets
      const set = a.my_assets - a.my_assets_importance_auto
      return {
        status: m.pdpa.suggested ? 'attention' : a.my_assets_importance_auto || !m.pdpa.marked ? 'partial' : 'ok',
        figure: `${n(set)} of ${plural(a.my_assets, 'asset')} in My Assets with an importance level set by a person · ${plural(m.pdpa.marked, 'system')} marked as holding personal data`,
        detail: m.pdpa.suggested
          ? `${plural(m.pdpa.suggested, 'personal-data suggestion')} waiting for review (PDPA tab)`
          : a.my_assets_importance_auto ? 'Set the importance level on each asset page (Importance)' : undefined,
      }
    },
  },
  {
    id: 'iso_unknown_devices',
    ref: 'A.5.9, A.8.1',
    controls: ['5.9', '8.1'],
    title: 'Unknown devices found and reviewed',
    asks: 'Know every device that connects to the organisation\'s information, including those nobody registered.',
    rule: 'Needs attention when a new device is waiting for review, or a computer or phone is missing from the connected asset register.',
    link: '/alerts?view=new_devices',
    evaluate: (m) => ({
      status: m.new_devices_open + m.sources.not_in_register ? 'attention' : 'ok',
      figure: `${plural(m.new_devices_open, 'new device')} waiting for review`,
      detail: m.sources.tools
        ? `${plural(m.sources.not_in_register, 'device')} seen but not in any register`
        : 'Connect an asset register to also find devices that are on the network but not registered',
    }),
  },
  {
    id: 'iso_disposal',
    ref: 'A.5.11, A.7.14',
    controls: ['5.11', '7.14'],
    title: 'Returned and disposed equipment stays gone',
    asks: 'Get assets back when people leave, and make sure equipment is wiped or destroyed before it is disposed of or re-used.',
    rule: 'Needs attention when a device marked retired, lost or disposed (in the asset register, or in the Inventory and seen after that) was seen in the last 7 days. Otherwise partial without a connected register: the wiping itself is recorded outside UMEagleEye.',
    link: '/inventory?scope=any&finding=retired_active',
    evaluate: (m) => m.sources.retired_active || m.sources.tools
      ? {
          status: m.sources.retired_active ? 'attention' : 'ok',
          figure: `${plural(m.sources.retired_active, 'device')} marked retired, lost or disposed but still active`,
          detail: 'Records of wiping and destruction are kept outside UMEagleEye',
        }
      : { status: 'partial', figure: 'No asset register connected', detail: 'Mark devices you retire in the Inventory (Status), or connect Snipe-IT or your asset spreadsheet (Integrations)' },
  },
  {
    id: 'iso_endpoints',
    ref: 'A.8.1, A.8.9',
    controls: ['8.1', '8.9'],
    title: 'Endpoints protected and securely configured',
    asks: 'Protect information on user endpoint devices, and set, keep and watch secure configurations of hardware, software and networks.',
    rule: 'Needs attention when a computer has no agent or the organisation\'s security baseline is below its target. Partial until a computer is assessed.',
    link: '/inventory?scope=any&gap=settings_issues',
    evaluate: (m) => {
      const b = m.baseline
      const noAgent = m.assets.computers - m.assets.computers_with_agent
      if (!b.assessed) return { status: 'partial', figure: 'No computer assessed yet', detail: 'Computers are assessed from their agent\'s inventory' }
      return {
        status: noAgent || (b.percent ?? 0) < b.target ? 'attention' : 'ok',
        figure: `Security baseline: ${pct(b.percent)} of checks passed (target ${b.target}%) · ${n(b.at_target)} of ${plural(b.assessed, 'computer')} at target`,
        detail: [noAgent ? `${plural(noAgent, 'computer')} without an agent, not assessed` : '', b.weakest ? `Weakest: ${b.weakest.title}, ${b.weakest.percent}%` : '']
          .filter(Boolean).join(' · ') || undefined,
      }
    },
  },
  {
    id: 'iso_privileged',
    ref: 'A.8.2, A.8.5',
    controls: ['8.2', '8.5'],
    title: 'Privileged access limited, sign-in secured',
    asks: 'Restrict and manage privileged access rights, and use secure authentication for systems and information.',
    rule: 'Needs attention when the baseline\'s Least privilege and accounts, or Passwords and sign-in, checks are below the target.',
    link: '/inventory?scope=any&gap=settings_issues',
    evaluate: (m) => ({
      status: groupsStatus(m, ['privilege', 'passwords']),
      // a part not judged yet says so in words, not with a dash
      figure: m.baseline.groups.privilege == null && m.baseline.groups.passwords == null
        ? 'Least privilege and accounts, Passwords and sign-in: no computer judged yet'
        : ['privilege', 'passwords'].map((g, i) => `${['Least privilege and accounts', 'Passwords and sign-in'][i]} ${m.baseline.groups[g] == null ? 'not judged yet' : pct(m.baseline.groups[g])}`).join(' · '),
      detail: `Target ${m.baseline.target}% of checks passed. No guest or shared accounts, few administrators, password and lock-out rules`,
    }),
  },
  {
    id: 'iso_malware',
    ref: 'A.8.7',
    controls: ['8.7'],
    title: 'Protection against malware',
    asks: 'Protect against malware, backed by user awareness.',
    rule: 'Needs attention when the baseline\'s Endpoint protection checks are below the target. User awareness is outside UMEagleEye.',
    link: '/inventory?scope=any&gap=settings_issues',
    evaluate: (m) => ({
      status: groupsStatus(m, ['endpoint']),
      figure: groupFigure(m, 'endpoint', 'Endpoint protection'),
      detail: 'Antivirus running, signatures at most 7 days old, SmartScreen / Gatekeeper',
    }),
  },
  {
    id: 'iso_vulns',
    ref: 'A.8.8',
    controls: ['8.8'],
    title: 'Technical vulnerabilities managed',
    asks: 'Get information about technical vulnerabilities in the systems in use, assess the exposure, and act in good time.',
    rule: `Needs attention when an exploited vulnerability is open, a computer runs an unsupported operating system, an alert is past its SLA, or a network has had no full scan in ${ASSESSMENT_DAYS} days.`,
    link: '/alerts?view=exploitable',
    evaluate: (m) => {
      const v = m.vulns
      const { active, not_assessed } = m.networks
      const issues = v.exploited_open + v.unsupported_os + m.fix.overdue + not_assessed.length
      return {
        status: issues ? 'attention' : 'ok',
        figure: `${plural(v.exploited_open, 'exploited vulnerability alert')} open · ${plural(m.fix.overdue, 'alert')} past SLA · ${plural(v.unsupported_os, 'computer')} on an unsupported OS`,
        detail: [
          `${plural(v.open_cve_alerts, 'vulnerable package')} open in all`,
          active ? `${n(active - not_assessed.length)} of ${plural(active, 'network')} fully scanned in ${ASSESSMENT_DAYS} days` : 'No network reported by an agent yet',
          m.fix.on_time_pct != null ? `${m.fix.on_time_pct}% resolved within SLA in the last 30 days` : '',
        ].filter(Boolean).join(' · '),
      }
    },
  },
  {
    id: 'iso_software',
    ref: 'A.8.19',
    controls: ['8.19'],
    title: 'Software on operational systems known',
    asks: 'Manage the installation of software on operational systems securely.',
    rule: 'Needs attention when a computer has no software bill of materials (SBOM) from the last 2 days. Partial without computer agents. Approving installs is outside UMEagleEye.',
    link: '/sbom',
    evaluate: (m) => {
      const { computers, current } = m.sbom
      if (!computers) return { status: 'partial', figure: 'No computer with an agent yet' }
      return {
        status: current < computers ? 'attention' : 'ok',
        figure: `${n(current)} of ${plural(computers, 'computer')} with an up-to-date SBOM`,
        detail: current < computers ? `${plural(computers - current, 'computer')} without one from the last 2 days` : 'Installed software and packages listed per computer, checked against known CVEs',
      }
    },
  },
  {
    id: 'iso_media',
    ref: 'A.7.10',
    controls: ['7.10'],
    title: 'Removable storage controlled',
    asks: 'Manage storage media through their life (use, transport, disposal) according to the classification scheme.',
    rule: 'No open issues when every computer blocks USB storage or allows only encrypted drives. Partial when some allow it: that can be the organisation\'s accepted rule, recorded outside UMEagleEye. Never scored.',
    link: '/inventory?scope=any&gap=no_agent',
    evaluate: (m) => {
      const r = m.pdpa.removable
      const reported = r.computers - r.unknown
      if (!reported) return { status: 'partial', figure: 'Not reported yet', detail: 'Computer agents report USB storage settings (Update agent)' }
      return {
        status: r.allowed ? 'partial' : 'ok',
        figure: `${n(r.blocked + r.read_only + r.encryption_required)} of ${plural(reported, 'computer')} control USB storage · ${n(r.allowed)} allow it`,
        detail: r.unknown ? `${plural(r.unknown, 'computer')} not reported yet (agent not updated)` : undefined,
      }
    },
  },
  {
    id: 'iso_crypto',
    ref: 'A.8.24',
    controls: ['8.24'],
    title: 'Disks encrypted',
    asks: 'Define and apply rules for the effective use of cryptography, including key management.',
    rule: 'Needs attention when the baseline\'s Disk encryption checks are below the target. Partial evidence at best: key management and encryption of data in transit are outside UMEagleEye.',
    link: '/inventory?scope=any&gap=settings_issues',
    evaluate: (m) => {
      const s = groupsStatus(m, ['disk'])
      return { status: s === 'ok' ? 'partial' : s, figure: groupFigure(m, 'disk', 'Disk encryption'), detail: 'BitLocker, LUKS or FileVault on the system disk' }
    },
  },
  {
    id: 'iso_logging',
    ref: 'A.8.15, A.8.17',
    controls: ['8.15', '8.17'],
    title: 'Logs kept and clocks synchronised',
    asks: 'Produce, keep, protect and analyse logs of activities, exceptions and faults; synchronise clocks to approved time sources.',
    rule: 'Needs attention when the baseline\'s Logging and time checks are below the target; otherwise partial, because these are the computers\' own logs, not a central log store.',
    link: '/inventory?scope=any&gap=settings_issues',
    evaluate: (m) => ({
      status: below(m, 'logging') ? 'attention' : 'partial',
      figure: groupFigure(m, 'logging', 'Logging and time'),
      detail: 'Sign-ins audited, logs kept across restarts, clocks synchronised',
    }),
  },
  {
    id: 'iso_monitoring',
    ref: 'A.8.16',
    controls: ['8.16'],
    title: 'Networks and endpoints monitored for anomalies',
    asks: 'Monitor networks, systems and applications for anomalous behaviour and act to assess possible incidents.',
    rule: 'Needs attention when a threat sighting is open. Partial when some computer agents have Threat sightings off.',
    link: '/threat-intel/matches',
    evaluate: (m) => {
      const s = m.sightings
      const coverage = s.host_agents ? `Threat sightings on for ${n(s.agents_on)} of ${plural(s.host_agents, 'computer agent')}` : 'No computer agents yet'
      if (s.open) return { status: 'attention', figure: plural(s.open, 'open threat sighting'), detail: coverage }
      return { status: s.host_agents && s.agents_on === s.host_agents ? 'ok' : 'partial', figure: 'No open threat sightings', detail: `${coverage} · drift audit every 6 hours` }
    },
  },
  {
    id: 'iso_threat_intel',
    ref: 'A.5.7',
    controls: ['5.7'],
    title: 'Threat intelligence',
    asks: 'Collect and analyse information about threats to produce threat intelligence the organisation can act on.',
    rule: `Needs attention when a source failed or has not loaded for ${FEED_STALE_HOURS} hours.`,
    link: '/threat-intel',
    evaluate: (m, now) => {
      const late = m.feeds.filter((f) => f.ok === false || hoursSince(f.last_ok_at, now) > FEED_STALE_HOURS)
      const names = (fs: typeof m.feeds) => fs.map((f) => f.source).join(', ')
      return {
        status: late.length ? 'attention' : 'ok',
        figure: late.length ? `${names(late)} not current` : `${names(m.feeds)}: all current`,
        detail: 'Matched against device addresses, software and DNS look-ups; MyCERT is the main source',
      }
    },
  },
  {
    id: 'iso_network',
    ref: 'A.8.20, A.8.22',
    controls: ['8.20', '8.22'],
    title: 'Networks secured and segregated',
    asks: 'Secure, manage and control networks and network devices, and separate groups of services, users and systems.',
    rule: 'Always partial: UMEagleEye maps the networks it measures and the devices on them, not the intended zones or firewall rules.',
    link: '/network-map',
    evaluate: (m) => ({
      status: 'partial',
      figure: `${plural(m.networks.active, 'network')} mapped · ${n(m.networks.mapped_by_network_agent)} read from routers and switches by a network agent`,
      detail: 'Compare the Network page with your own design; zones and segregation rules are not recorded here',
    }),
  },
  {
    id: 'iso_incidents',
    ref: 'A.5.24–A.5.26',
    controls: ['5.24', '5.25', '5.26'],
    title: 'Security events assessed and handled',
    asks: 'Plan for incidents, assess each security event and decide whether it is an incident, and respond by documented procedures.',
    rule: 'Needs attention when a possible compromise is open and not yet assessed in the breach register. The incident response plan itself is outside UMEagleEye.',
    link: '/alerts?view=threat_intel',
    evaluate: (m) => {
      const p = m.pdpa
      return {
        status: p.compromise_unassessed ? 'attention' : 'ok',
        figure: `${plural(p.compromise_open, 'possible compromise')} open · ${n(p.compromise_unassessed)} not assessed`,
        detail: `Possible compromises are P1 alerts with the shortest SLA · Breach register: ${plural(p.breaches, 'entry', 'entries')}`,
      }
    },
  },
  {
    id: 'iso_pii',
    ref: 'A.5.34',
    controls: ['5.34'],
    title: 'Privacy and protection of personal data',
    asks: 'Identify and meet the requirements for protecting personal data under the laws that apply (in Malaysia, the PDPA).',
    rule: 'Needs attention when personal-data suggestions are waiting, or a system holding personal data has an exploited or critical vulnerability, an alert past its SLA, or is below the baseline target. Partial when no system is marked. The PDPA tab has the detail.',
    link: '/compliance?framework=pdpa',
    evaluate: (m) => {
      const p = m.pdpa
      if (!p.marked) return { status: p.suggested ? 'attention' : 'partial', figure: 'No system marked as holding personal data yet', detail: p.suggested ? `${plural(p.suggested, 'suggestion')} waiting for review` : undefined }
      const issues = p.suggested + p.marked_exploited + p.marked_critical + p.marked_overdue + p.marked_below_target
      return {
        status: issues ? 'attention' : 'ok',
        figure: `${plural(p.marked, 'system')} holding personal data · ${n(p.marked_exploited + p.marked_critical + p.marked_overdue)} serious or late alerts on them`,
        detail: p.suggested ? `${plural(p.suggested, 'suggestion')} waiting for review` : 'See the PDPA tab for each duty',
      }
    },
  },
  {
    id: 'iso_measurement',
    ref: 'Clause 9.1',
    title: 'Security performance measured',
    asks: 'Decide what to monitor and measure about information security, how and when, and evaluate the results.',
    rule: 'Shown, not judged: the share of alerts resolved within their SLA, how long fixes take, and the Monthly report. What the ISMS measures is the organisation\'s choice.',
    link: '/alerts/rules',
    evaluate: (m, now) => {
      const age = hoursSince(m.monthly_report.last_at, now)
      return {
        status: 'info',
        figure: m.fix.on_time_pct != null
          ? `${m.fix.on_time_pct}% of alerts resolved within SLA in the last 30 days (${plural(m.fix.on_time_resolved, 'alert')})`
          : 'No alert resolved in the last 30 days',
        detail: `${plural(m.fix.overdue, 'alert')} past SLA, ${n(m.fix.due_7d)} due in 7 days${
          !m.monthly_report.checked ? '' : age <= MONTHLY_REPORT_DAYS * 24 ? ' · Monthly report current' : ' · No Monthly report in the last month'}`,
      }
    },
  },
]

const OUTSIDE: Framework['outside'] = [
  { ref: 'Clauses 4–7', title: 'Context, scope, leadership, policy, roles, resources, awareness and documented information' },
  { ref: 'Clauses 6.1, 8', title: 'Risk assessment, risk treatment and the Statement of Applicability' },
  { ref: 'Clauses 9.2–10', title: 'Internal audit, management review and continual improvement' },
  { ref: 'A.5.1–A.5.6, A.5.8', title: 'Policies, roles, segregation of duties, authorities, interest groups, security in projects' },
  { ref: 'A.5.10, A.5.13–A.5.18', title: 'Acceptable use, labelling, information transfer, access control and identity processes' },
  { ref: 'A.5.19–A.5.23', title: 'Suppliers and cloud services' },
  { ref: 'A.5.27–A.5.30', title: 'Lessons from incidents, evidence, continuity and ICT readiness' },
  { ref: 'A.5.31–A.5.33, A.5.35–A.5.37', title: 'Legal requirements, records, independent review, documented procedures' },
  { ref: 'A.6.1–A.6.8', title: 'People: screening, terms, awareness and training, discipline, leaving, NDAs, remote working, event reporting' },
  { ref: 'A.7.1–A.7.9, A.7.11–A.7.13', title: 'Physical security of sites, rooms, equipment, utilities and cabling' },
  { ref: 'A.8.3–A.8.4, A.8.6, A.8.10–A.8.14', title: 'Information access, source code, capacity, deletion, masking, DLP, backup, redundancy' },
  { ref: 'A.8.18, A.8.21, A.8.23', title: 'Privileged utilities, network services agreements, web filtering' },
  { ref: 'A.8.25–A.8.34', title: 'Secure development, testing, change management and audit testing' },
]

export const ISO27001: Framework = {
  id: 'iso27001',
  title: 'ISO 27001',
  issue: 'ISO/IEC 27001:2022 with Amendment 1:2024, Annex A (control numbers checked against public listings, 21 December 2026)',
  intro: 'The international standard for an information security management system (ISMS). These rows show what UMEagleEye can evidence for the technical Annex A controls, from live data, to support your Statement of Applicability and an auditor\'s review. Certification is decided by an accredited auditor against your own risk assessment: this is evidence, not a certification or compliance rating.',
  rows: ROWS,
  outside: OUTSIDE,
  controlCount: 93,
}
