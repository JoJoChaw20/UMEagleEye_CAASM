/**
 * The PDPA 2010 (Act 709, amended by Act A1727) on the Frameworks page: PURE rows over Measures (measures.ts).
 *
 * Every Malaysian organisation that processes personal data in commercial transactions is bound by it, SMEs
 * included. The rows show what UMEagleEye can evidence for the Security Principle (s.9) and the Personal Data
 * Protection Standard 2015 (still the one in force: its revision has only been consulted on), breach
 * notification (s.12B), the DPO (s.12A) and retention (s.10). Sections are Act 709's numbers; the Standard's
 * items are cited as "Standard 4.1(7)". Checked against the official texts on 29 Nov 2026
 * (docs/plans/2026-11-29-frameworks-pdpa-bm.md). Paraphrased, never quoted. Not legal advice.
 * Tested by pdpa.test.ts.
 */

import { COMMISSIONER_HOURS } from '../breach'
import { UNSEEN_DAYS, n, plural, type Framework, type FrameworkRow, type Measures } from './measures'

const pct = (v: number | null | undefined) => (v == null ? '—' : `${v}%`)
const below = (m: Measures, group: string) => {
  const v = m.baseline.groups[group]
  return v != null && v < m.baseline.target
}
/** "Endpoint protection 82%" across computers, with the target */
const groupFigure = (m: Measures, group: string, label: string) =>
  m.baseline.groups[group] == null ? `${label}: no computer judged yet` : `${label}: ${pct(m.baseline.groups[group])} of checks passed (target ${m.baseline.target}%)`
const noneMarked = (m: Measures) => m.pdpa.marked === 0

const ROWS: FrameworkRow[] = [
  {
    id: 'personal_data_systems',
    ref: 'PDPA s.9',
    title: 'Systems holding personal data are known',
    asks: 'Protect personal data against loss, misuse and unauthorised access, which starts with knowing where it is kept.',
    rule: 'Needs attention while UMEagleEye has suggestions waiting for review. Partial when no system is marked yet. A person marks each system; UMEagleEye only suggests.',
    link: '/inventory?scope=any&personal_data=marked',
    evaluate: (m) => {
      const p = m.pdpa
      const figure = p.marked ? `${plural(p.marked, 'system')} marked as holding personal data (${n(p.sensitive)} sensitive)` : 'No system marked as holding personal data yet'
      const detail = p.suggested ? `${plural(p.suggested, 'suggestion')} waiting for review (Frameworks › PDPA, this requirement)` : 'Mark the systems that keep customer or staff data on their asset page'
      return { status: p.suggested ? 'attention' : p.marked ? 'ok' : 'partial', figure, detail }
    },
  },
  {
    id: 'marked_security',
    ref: 'PDPA s.9',
    title: 'Those systems are kept secure',
    asks: 'Take practical steps to keep personal data from loss, misuse, modification and unauthorised access or disclosure.',
    rule: 'Needs attention when a marked system has an exploited or critical vulnerability open, an overdue alert, or is below the baseline target. Partial when no system is marked.',
    link: '/inventory?scope=any&personal_data=marked',
    evaluate: (m) => {
      const p = m.pdpa
      if (noneMarked(m)) return { status: 'partial', figure: 'No system marked yet', detail: 'Mark systems holding personal data to see their security here' }
      const issues = p.marked_exploited + p.marked_critical + p.marked_overdue + p.marked_below_target
      return {
        status: issues ? 'attention' : 'ok',
        figure: `On marked systems: ${plural(p.marked_exploited, 'exploited vulnerability', 'exploited vulnerabilities')} · ${plural(p.marked_critical, 'critical alert')} · ${plural(p.marked_overdue, 'overdue alert')}`,
        detail: p.marked_assessed ? `${n(p.marked_below_target)} of ${plural(p.marked_assessed, 'assessed system')} below the baseline target` : 'None of them is assessed by the security baseline (no agent)',
      }
    },
  },
  {
    id: 'marked_exposed',
    ref: 'PDPA s.9',
    title: 'Not exposed to the internet',
    asks: 'Guard personal data against unauthorised access, including from the internet.',
    rule: 'Needs attention when a marked system is internet-facing or has an open exposure alert (for example a database answering without a password).',
    link: '/inventory?scope=any&personal_data=marked',
    evaluate: (m) => {
      const p = m.pdpa
      if (noneMarked(m)) return { status: 'partial', figure: 'No system marked yet' }
      return {
        status: p.marked_internet_facing || p.marked_exposure_alerts ? 'attention' : 'ok',
        figure: `${plural(p.marked_internet_facing, 'marked system')} internet-facing · ${plural(p.marked_exposure_alerts, 'exposure alert')} open on them`,
      }
    },
  },
  {
    id: 'malware',
    ref: 'Standard 4.1(7)(8)',
    title: 'Antivirus kept updated, malware kept out',
    asks: 'Keep anti-virus updated and protect computer systems from malware.',
    rule: 'Needs attention when the baseline’s Endpoint protection checks are below the target, across all computers (staff computers handle personal data too).',
    link: '/inventory?scope=any&gap=settings_issues',
    evaluate: (m) => ({
      status: m.baseline.groups.endpoint == null ? 'partial' : below(m, 'endpoint') ? 'attention' : 'ok',
      figure: groupFigure(m, 'endpoint', 'Endpoint protection'),
      detail: 'Antivirus running, signatures at most 7 days old, SmartScreen / Gatekeeper',
    }),
  },
  {
    id: 'access_control',
    ref: 'Standard 4.1(3)(4)',
    title: 'Access controlled, each with an ID and password',
    asks: 'Control and limit staff access to personal data, with a user ID and password for each authorised person.',
    rule: 'Needs attention when the baseline’s Least privilege and accounts checks are below the target. They support this item: the Standard asks for IDs and passwords, not how strong they are.',
    link: '/inventory?scope=any&gap=settings_issues',
    evaluate: (m) => ({
      status: m.baseline.groups.privilege == null ? 'partial' : below(m, 'privilege') ? 'attention' : 'ok',
      figure: groupFigure(m, 'privilege', 'Least privilege and accounts'),
      detail: 'No guest or shared accounts, no empty passwords or automatic login, few administrators',
    }),
  },
  {
    id: 'removable_media',
    ref: 'Standard 4.1(9)(10), 6.1(7)',
    title: 'Removable media controlled',
    asks: 'No transfer or storage of personal data on removable media (or the cloud) without written approval from top management, and a record of each transfer.',
    rule: 'No open issues when every computer blocks USB storage or allows only encrypted drives. Partial when some allow it: the Standard permits that with written approval from top management and a record of each transfer, which stay with the organisation. Never scored.',
    link: '/inventory?scope=any&gap=no_agent',
    evaluate: (m) => {
      const r = m.pdpa.removable
      const reported = r.computers - r.unknown
      if (!reported) return { status: 'partial', figure: 'Not reported yet', detail: 'Computer agents report USB storage settings from the 29 November 2026 update (Update agent)' }
      const controlled = r.blocked + r.read_only + r.encryption_required
      return {
        status: r.allowed ? 'partial' : 'ok',
        figure: `${n(controlled)} of ${plural(reported, 'computer')} control USB storage (${n(r.blocked + r.read_only)} block copying, ${n(r.encryption_required)} only to encrypted drives) · ${n(r.allowed)} allow it`,
        detail: r.allowed
          ? 'Where USB storage is allowed, keep top management’s written approval and a record of each transfer of personal data'
          : r.unknown ? `${plural(r.unknown, 'computer')} not reported yet (agent not updated)` : undefined,
      }
    },
  },
  {
    id: 'access_records',
    ref: 'Standard 4.1(12)',
    title: 'Records of access kept',
    asks: 'Keep records of access to personal data, ready when the Commissioner asks.',
    rule: 'Needs attention when the baseline’s Logging checks are below the target; otherwise partial, because these are the computers’ own logs, not records of who opened which personal data.',
    link: '/inventory?scope=any&gap=settings_issues',
    evaluate: (m) => ({
      status: below(m, 'logging') ? 'attention' : 'partial',
      figure: groupFigure(m, 'logging', 'Logging and time'),
      detail: 'Sign-ins audited, logs kept across restarts, clocks synchronised',
    }),
  },
  {
    id: 'beyond_standard',
    ref: 'PDPA s.9 (beyond the 2015 Standard)',
    title: 'Patches, disk encryption and strong passwords',
    asks: 'Practical security steps the 2015 Standard does not list one by one; its revision, consulted on in 2024 and 2025, proposes them.',
    rule: 'Needs attention when the baseline’s Patches, Disk encryption or Passwords checks are below the target.',
    link: '/inventory?scope=any&gap=settings_issues',
    evaluate: (m) => {
      const groups = [['patches', 'Patches'], ['disk', 'Disk encryption'], ['passwords', 'Passwords']] as const
      const judged = groups.filter(([g]) => m.baseline.groups[g] != null)
      if (!judged.length) return { status: 'partial', figure: 'No computer judged yet' }
      return {
        status: judged.some(([g]) => below(m, g)) ? 'attention' : 'ok',
        figure: groups.map(([g, label]) => `${label} ${pct(m.baseline.groups[g])}`).join(' · '),
        detail: `Target ${m.baseline.target}% of checks passed`,
      }
    },
  },
  {
    id: 'breach_readiness',
    ref: 'PDPA s.12B',
    title: 'Ready to notify a breach in time',
    asks: `Notify the Commissioner of a breach likely to cause significant harm, as the Commissioner’s guideline puts it within ${COMMISSIONER_HOURS} hours; tell the people affected within 7 days after; keep a register of every breach.`,
    rule: 'Needs attention when a possible compromise is open and not yet assessed in the breach register, or a register entry has a notice past its deadline.',
    link: '/frameworks?framework=breaches',
    evaluate: (m) => {
      const p = m.pdpa
      const status = p.compromise_unassessed || p.breaches_overdue ? 'attention' : 'ok'
      return {
        status,
        figure: `${plural(p.compromise_open, 'possible compromise')} open (${n(p.compromise_on_marked)} on marked systems) · ${n(p.compromise_unassessed)} not assessed`,
        detail: p.breaches
          ? `Breach register: ${plural(p.breaches, 'entry', 'entries')}, ${n(p.breaches_open)} with a notice due${p.breaches_overdue ? `, ${n(p.breaches_overdue)} overdue` : ''}`
          : 'Breach register: no entries',
      }
    },
  },
  {
    id: 'dpo',
    ref: 'PDPA s.12A',
    title: 'Data Protection Officer',
    asks: 'Appoint a DPO when processing personal data of more than 20,000 people, sensitive or financial data of more than 10,000, or regularly and systematically monitoring personal data; register the DPO with the Commissioner within 21 days.',
    rule: 'Partial until a DPO is recorded, or recorded as not required with the reason (the DPO guideline suggests keeping that reason). UMEagleEye cannot count the people whose data you hold.',
    link: '/frameworks?framework=pdpa',
    evaluate: (m) => {
      const d = m.pdpa.dpo
      if (!d) return { status: 'partial', figure: 'No DPO recorded', detail: 'Record the DPO, or why one is not required (Tenant Superadmin)' }
      return d.status === 'appointed'
        ? { status: 'ok', figure: `DPO: ${d.name}`, detail: d.registered_on ? `Registered with the Commissioner on ${d.registered_on}` : 'Registration date with the Commissioner not recorded' }
        : { status: 'ok', figure: 'Recorded as not required', detail: d.reason }
    },
  },
  {
    id: 'retention',
    ref: 'PDPA s.10; Standard 6.1',
    title: 'Data no longer needed is disposed of',
    asks: 'Keep personal data no longer than needed, then destroy or permanently delete it, with a record of disposal.',
    rule: `Needs attention when a marked system is listed as retired or lost but still active, or has not been seen in ${UNSEEN_DAYS} days (was it disposed of properly?). Otherwise partial: disposal records and schedules are kept outside UMEagleEye.`,
    link: '/inventory?scope=any&personal_data=marked',
    evaluate: (m) => {
      const p = m.pdpa
      if (noneMarked(m)) return { status: 'partial', figure: 'No system marked yet' }
      return {
        status: p.marked_retired_active || p.marked_unseen_30d ? 'attention' : 'partial',
        figure: `${plural(p.marked_retired_active, 'marked system')} retired but active · ${n(p.marked_unseen_30d)} not seen in ${UNSEEN_DAYS} days`,
        detail: 'Disposal records and the 24-month disposal schedule are kept outside UMEagleEye',
      }
    },
  },
]

const OUTSIDE: Framework['outside'] = [
  { ref: 's.6, s.7', title: 'Consent, and the notice to individuals in Bahasa Melayu and English' },
  { ref: 's.8', title: 'Disclosure of personal data' },
  { ref: 's.11, s.12, s.30-s.43A', title: 'Data integrity, access and correction requests, data portability' },
  { ref: 'Standard 4.1(1)(2)(5)', title: 'Register of staff handling personal data, ending access when they leave' },
  { ref: 'Standard 4.1(6)', title: 'Physical security of where data is kept' },
  { ref: 'Standard 4.1(7)', title: 'Backup and recovery kept updated' },
  { ref: 'Standard 4.1(11)(13)(14)', title: 'Cloud transfer rules, staff confidentiality, contracts with processors' },
  { ref: 's.129', title: 'Transfers of personal data outside Malaysia' },
  { ref: 's.14-s.16', title: 'Registration as a data controller (for the classes that must register)' },
]

export const PDPA: Framework = {
  id: 'pdpa',
  title: 'PDPA',
  issue: 'Personal Data Protection Act 2010 (Act 709) as amended by Act A1727 (reprint of 15 September 2026); Personal Data Protection Standard 2015; Commissioner’s guidelines on data breach notification and on the DPO (2025)',
  intro: 'The Personal Data Protection Act binds every Malaysian organisation that handles customer or staff data. These rows show what UMEagleEye can evidence for its security, breach and retention duties, from live data. It is evidence for your own assessment, not legal advice and not a compliance rating.',
  rows: ROWS,
  outside: OUTSIDE,
}
