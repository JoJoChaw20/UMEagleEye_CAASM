/**
 * The organisation-level Frameworks page (docs/plans/2026-11-29-frameworks-pdpa-bm.md): PURE types and rules.
 *
 * services/frameworkMeasures.ts gathers one set of figures per tenant (Measures), from the same definitions as
 * the lists they link to (Inventory filters, Alerts views, Discovery, SBOM, Threat Intel). Each framework
 * (lib/frameworks/rmitOrg.ts, later pdpa.ts) is a list of rows; a row reads the figures and says what UMEagleEye
 * shows and whether anything needs attention. There is no overall score: the page shows evidence, it never says
 * an organisation is "compliant". Tested by rmitOrg.test.ts.
 */

import type { DpoRecord } from '../breach'

/** No open issues / Needs attention / UMEagleEye covers only part of it / measured, not judged */
export type RowStatus = 'ok' | 'attention' | 'partial' | 'info'

export const ROW_STATUSES: readonly RowStatus[] = ['attention', 'partial', 'ok', 'info']

/** The sources load nightly: a source not loaded in this long missed a run (as the Threat Intel page says). */
export const FEED_STALE_HOURS = 36
/** RMiT App 5 D.2: vulnerability assessment of each network at least quarterly. */
export const ASSESSMENT_DAYS = 90
/** A network counts when an agent or crawl reported from it this recently. */
export const ACTIVE_NETWORK_DAYS = 30
/** RMiT App 5 C.3: a threat assessment report every month (made automatically on the 1st). */
export const MONTHLY_REPORT_DAYS = 31
/** A system holding personal data not seen this long: was it disposed of properly? */
export const UNSEEN_DAYS = 30

export interface Measures {
  generated_at: string
  assets: {
    total: number
    /** servers and workstations, and those an agent reports from */
    computers: number
    computers_with_agent: number
    my_assets: number
    my_assets_no_owner: number
    /** in My Assets with the importance level left automatic (no person set it: assets.criticality_override) */
    my_assets_importance_auto: number
  }
  /** connected tools (services/sourceChecks.ts sourceSummary); tools 0 = none connected */
  sources: {
    tools: number
    confirmed: number
    confirmed_percent: number | null
    listed_only: number
    not_seen: number
    not_in_register: number
    retired_active: number
  }
  /** open new-device alerts (the dashboard's Unclaimed new devices) */
  new_devices_open: number
  baseline: {
    percent: number | null
    assessed: number
    at_target: number
    target: number
    weakest: { title: string; paras: string; percent: number } | null
    /** % passed per RMiT group (lib/rmitMap.ts RmitGroup), null when none judged */
    groups: Record<string, number | null>
  }
  /** PDPA: systems a person marked as holding personal data, and the breach register (lib/breach.ts) */
  pdpa: {
    marked: number
    sensitive: number
    /** not marked, and lib/personalData.ts finds a reason */
    suggested: number
    marked_assessed: number
    marked_below_target: number
    marked_exploited: number
    marked_critical: number
    marked_overdue: number
    marked_internet_facing: number
    marked_exposure_alerts: number
    marked_retired_active: number
    marked_unseen_30d: number
    /** open tier-1 alerts (possible compromise), those on marked systems, and those not in the register */
    compromise_open: number
    compromise_on_marked: number
    compromise_unassessed: number
    breaches: number
    breaches_open: number
    breaches_overdue: number
    dpo: DpoRecord | null
    /** USB storage on computers with an agent (lib/removableMedia.ts); unknown = an agent before build 4 */
    removable: { computers: number; blocked: number; read_only: number; encryption_required: number; allowed: number; unknown: number }
  }
  vulns: { open_cve_alerts: number; exploited_open: number; unsupported_os: number }
  fix: {
    overdue: number
    due_7d: number
    on_time_pct: number | null
    on_time_resolved: number
    time_to_resolve: { type: string; resolved: number; median_hours: number; reliable: boolean }[]
  }
  /** computers with an agent or an SBOM; current = an SBOM within 2 days, or one being made */
  sbom: { computers: number; current: number }
  networks: {
    active: number
    mapped_by_network_agent: number
    /** active networks with no completed full scan in ASSESSMENT_DAYS */
    not_assessed: { subnet: string; last_full_scan_at: string | null }[]
  }
  feeds: { source: string; ok: boolean | null; last_ok_at: string | null }[]
  /** open threat sightings (R7), and computer agents with Threat sightings on */
  sightings: { open: number; host_agents: number; agents_on: number }
  /** checked false: the Monthly reports' listing was not read (the assistant's lookup), so last_at says nothing */
  monthly_report: { last_at: string | null; checked: boolean }
}

export interface RowResult {
  status: RowStatus
  /** the live figure, one line */
  figure: string
  /** what stands out, or how to get evidence; optional */
  detail?: string
}

export interface FrameworkRow {
  id: string
  /** the paragraph(s), as cited: "RMiT 11.3(h)", "App 12 §8.1.7" */
  ref: string
  title: string
  /** what it asks, paraphrased (never quoted) */
  asks: string
  /** when the row says Needs attention (or why it is only partial evidence) */
  rule: string
  /** the list behind the figure, a frontend path */
  link: string
  /** the numbered controls the row gives evidence for ("5.9", "8.8"), for a framework with a control set (ISO) */
  controls?: string[]
  evaluate: (m: Measures, now: Date) => RowResult
}

export interface Framework {
  id: string
  title: string
  issue: string
  intro: string
  rows: FrameworkRow[]
  /** requirements UMEagleEye cannot evidence, listed so the page never implies full coverage */
  outside: { ref: string; title: string }[]
  /** how many controls the framework has (ISO 27001 Annex A: 93), to say how many the rows cover */
  controlCount?: number
}

/** Controls a framework's rows give evidence for: all of them, and those only from rows that are partial now. */
export function controlCoverage(f: Framework, rows: { controls?: string[]; status: RowStatus }[]) {
  if (!f.controlCount) return null
  const all = new Set(rows.flatMap((r) => r.controls ?? []))
  const full = new Set(rows.filter((r) => r.status !== 'partial').flatMap((r) => r.controls ?? []))
  return { total: f.controlCount, evidenced: all.size, partial_only: [...all].filter((c) => !full.has(c)).length }
}

export const n = (v: number) => v.toLocaleString('en-MY')
export const plural = (v: number, one: string, many = `${one}s`) => `${n(v)} ${v === 1 ? one : many}`

export function hoursSince(ts: string | null, now: Date): number {
  return ts ? (now.getTime() - new Date(ts).getTime()) / 3600_000 : Infinity
}

/** A framework's rows evaluated against the figures, and how many rows have each status. */
export function evaluateFramework(f: Framework, m: Measures, now: Date) {
  const rows = f.rows.map((r) => {
    const { id, ref, title, asks, rule, link, controls } = r
    return { id, ref, title, asks, rule, link, ...(controls ? { controls } : {}), ...r.evaluate(m, now) }
  })
  const counts = Object.fromEntries(ROW_STATUSES.map((s) => [s, rows.filter((r) => r.status === s).length])) as Record<RowStatus, number>
  return {
    framework: f.id, title: f.title, issue: f.issue, intro: f.intro, generated_at: m.generated_at, counts, rows, outside: f.outside,
    coverage: controlCoverage(f, rows),
  }
}
