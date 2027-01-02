// How urgent an alert is: its tier (why it is urgent), its score (how risky, 0-100, comparable
// across alert types) and its fix-time target (when it is due). PURE: lib/priority.ts holds the
// same rules as SQL for sorting and counting, and alertRank.test.ts checks both agree.
//
//   tier 1  Compromise  threat intelligence seen on a host (indicator match or sighting) rated
//                       high or critical                                    investigate in 24 h
//   tier 2  Exploited   a CVE on CISA KEV, or a missing Windows update that fixes an exploited CVE
//                                                         7 days internet-facing, 14 days otherwise
//   tier 3  Fix         other vulnerabilities (packages, services, Windows updates), exposures,
//                       a risky port that opened              critical 15 / high 30 / medium 90 / low 180 days
//   tier 4  Review      new devices, configuration and version changes, other new ports,
//                       watchlist hits, weak threat-intel matches               review in 7 days
//
// Score: a vulnerability keeps its validated composite risk score (lib/riskScore.ts:
// 0.40 CVSS + 0.35 EPSS + 0.15 criticality + 10 if threat intel names it). Other alerts use
// 0.85 x base(severity) + 0.15 x criticality x 10, base critical 85 / high 70 / medium 50 / low 30.
// Internet-facing counts once: +15 for alerts whose severity does not already include it.
//
// Targets: CISA BOD 22-01 (KEV in two weeks), PCI DSS v4.0 6.3.3 (critical patches in a month)
// and common enterprise practice. A tenant may change any of them (tenants.sla_policy, hours).
import { RISKY_PORTS } from './exposure'

export type Tier = 1 | 2 | 3 | 4
export type Severity = 'critical' | 'high' | 'medium' | 'low'
/** Resolution SLA keys (time to fix), then the response SLA keys (time until a person first acts), one per priority. */
export type ResolutionKey = 'compromise' | 'kev_exposed' | 'kev' | 'critical' | 'high' | 'medium' | 'low' | 'review'
export type AckKey = 'ack_p1' | 'ack_p2' | 'ack_p3' | 'ack_p4'
export type SlaKey = ResolutionKey | AckKey

export const TIER_LABEL: Record<Tier, string> = { 1: 'Compromise', 2: 'Exploited', 3: 'Fix', 4: 'Review' }
/** How the tiers are shown to people: SOC priorities P1 (most urgent) to P4. */
export const PRIORITY_LABEL: Record<Tier, string> = { 1: 'P1', 2: 'P2', 3: 'P3', 4: 'P4' }

const H = 1, D = 24
/** Default SLA targets in hours: resolution (CISA BOD 22-01, PCI DSS 6.3.3, common practice), then response
 *  (common SOC practice: P1 within the hour, P2 within 4 hours, P3 the next day, P4 within 3 days). */
export const SLA_DEFAULTS: Record<SlaKey, number> = {
  compromise: 24 * H,
  kev_exposed: 7 * D,
  kev: 14 * D,
  critical: 15 * D,
  high: 30 * D,
  medium: 90 * D,
  low: 180 * D,
  review: 7 * D,
  ack_p1: 1 * H,
  ack_p2: 4 * H,
  ack_p3: 24 * H,
  ack_p4: 72 * H,
}
export const ACK_KEYS: readonly AckKey[] = ['ack_p1', 'ack_p2', 'ack_p3', 'ack_p4']
export const ackKeyOf = (tier: Tier): AckKey => `ack_p${tier}` as AckKey
export const SLA_KEYS = Object.keys(SLA_DEFAULTS) as SlaKey[]
/** The range a tenant may set, in hours: 1 hour to 1 year. */
export const SLA_MIN_HOURS = 1
export const SLA_MAX_HOURS = 365 * D

/** A tenant's stored policy, cleaned: only known keys with whole hours in range. */
export function cleanSlaPolicy(raw: unknown): Partial<Record<SlaKey, number>> {
  const out: Partial<Record<SlaKey, number>> = {}
  if (!raw || typeof raw !== 'object') return out
  for (const k of SLA_KEYS) {
    const v = Number((raw as Record<string, unknown>)[k])
    if (Number.isInteger(v) && v >= SLA_MIN_HOURS && v <= SLA_MAX_HOURS) out[k] = v
  }
  return out
}

/** The targets in force: the tenant's own values over the defaults. */
export function slaPolicy(raw: unknown): Record<SlaKey, number> {
  return { ...SLA_DEFAULTS, ...cleanSlaPolicy(raw) }
}

/** Every organisation at once (the platform superadmin with no tenant chosen): the strictest target per key as
 *  sla_policy and the loosest as sla_policy_max, so a page states "within 24 hours–3 days", not one tenant's or the
 *  default. With no tenant, the defaults. */
export function slaPolicyAcross(raws: unknown[]): { sla_policy: Record<SlaKey, number>; sla_policy_max: Record<SlaKey, number> } {
  const all = raws.length ? raws.map(slaPolicy) : [slaPolicy({})]
  const pick = (f: (...n: number[]) => number) =>
    Object.fromEntries(SLA_KEYS.map((k) => [k, f(...all.map((p) => p[k]))])) as Record<SlaKey, number>
  return { sla_policy: pick(Math.min), sla_policy_max: pick(Math.max) }
}

export interface RankInput {
  type: string
  severity: Severity
  details: Record<string, unknown>
  compositeRiskScore: number | null
  internetFacing: boolean
  criticality: number | null
}

const SEVERE = new Set(['critical', 'high'])
// Alert types whose severity is already raised for an internet-facing asset (their producers
// add a level), so the ranking does not add internet-facing a second time.
const SEVERITY_HAS_EXPOSURE = new Set(['exposure', 'vulnerable_service', 'port_opened', 'new_device', 'config_change'])
const BASE: Record<Severity, number> = { critical: 85, high: 70, medium: 50, low: 30 }
const FIX_TYPES = new Set(['cve_detected', 'vulnerable_service', 'os_patch_missing', 'exposure', 'security_baseline'])

// exploited in the wild: a CVE on CISA KEV or named exploited by MyCERT, or a MyCERT advisory an SBOM package alert
// carries (R12 folded in: details.advisories) that says the program's flaw is exploited
const isKev = (d: Record<string, unknown>) => d.kev === true || Number(d.kev_count ?? 0) > 0
  || (Array.isArray(d.advisories) && d.advisories.some((a) => (a as { exploited?: unknown })?.exploited === true))
const aiUnlikely = (d: Record<string, unknown>) => (d.ai_triage as { exploitability?: unknown } | undefined)?.exploitability === 'unlikely_on_this_host'
// a release an advisory calls malicious (lib/packageAlerts.ts details.malware_scope 'version'): remove it, as urgent as an
// exploited CVE. A name-only match (every version of the name) may be another product's package of that name: a review.
const isMalware = (d: Record<string, unknown>) => d.malware === true && d.malware_scope === 'version'
const isNameMalware = (d: Record<string, unknown>) => d.malware === true && d.malware_scope !== 'version'
/** The score an AI "likely exploitable here" verdict lifts a package alert to, within its tier (high 85, medium 70). */
const aiLikelyFloor = (d: Record<string, unknown>) => {
  const t = d.ai_triage as { exploitability?: unknown; confidence?: unknown } | undefined
  return t?.exploitability !== 'likely' ? 0 : t.confidence === 'high' ? 85 : t.confidence === 'medium' ? 70 : 0
}

export function tierOf(a: Pick<RankInput, 'type' | 'severity' | 'details'>): Tier {
  const d = a.details
  if (a.type === 'cti_match') {
    // R12 (lib/advisoryProducts.ts): an advisory names this program in a vulnerable version, so it is a fix to install,
    // and exploited per the advisory it is as urgent as a KEV CVE
    if (d.rule === 'R12') return d.exploited === true ? 2 : 3
    if (d.match_kind === 'watchlist') return 4
    return SEVERE.has(a.severity) ? 1 : 4
  }
  if (isKev(d) || isMalware(d) || (a.type === 'os_patch_missing' && Number(d.exploited ?? 0) > 0)) return 2
  // offline AI triage, or a package knowledge rule (lib/packageTriage.ts, run 'rule', medium confidence), judged it unlikely
  // to be exploitable on this host (lib/aiTriage.ts), or a malware record matched
  // only the name (lib/maliciousPackages.ts malwareFindingScope): review, not fix
  if (a.type === 'cve_detected' && (aiUnlikely(d) || isNameMalware(d))) return 4
  if (FIX_TYPES.has(a.type)) return 3
  if (a.type === 'port_opened' && Number(d.port) in RISKY_PORTS) return 3
  return 4
}

const crit10 = (c: number | null) => Math.max(c ?? 5, 1) * 10

/** 0-100, comparable across alert types (before the internet-facing step). */
export function baseScore(a: RankInput): number {
  const d = a.details
  if (a.type === 'cve_detected' && a.compositeRiskScore != null) {
    // an SBOM package with nothing to install yet waits behind fixable work, unless exploited
    const urgent = isKev(d) || isMalware(d)
    // malware is not "waiting for a fix": a name match is a review at its own score, not halved
    const noFix = d.shape === 'package' && Number(d.fixable_count ?? 1) === 0 && !urgent && !isNameMalware(d)
    const base = a.compositeRiskScore * (noFix || (aiUnlikely(d) && !urgent) ? 0.5 : 1)
    // malware has no CVSS or EPSS to score it: it starts at 90; an AI "likely" verdict lifts it within its tier
    return Math.max(base, isMalware(d) ? 90 : 0, aiLikelyFloor(d))
  }
  if (a.type === 'vulnerable_service' && d.max_cvss != null) {
    // the composite formula on its worst CVE (no EPSS from a banner): CVSS, criticality, KEV
    return 0.40 * Number(d.max_cvss) * 10 + 0.15 * crit10(a.criticality) + (isKev(d) ? 10 : 0)
  }
  if (a.type === 'os_patch_missing') {
    // MSRC rates the missing fixes; an exploited or Critical fix counts as CVSS 9.0, otherwise 7.5
    const cvss = Number(d.exploited ?? 0) > 0 || Number(d.critical ?? 0) > 0 ? 9.0 : 7.5
    return 0.40 * cvss * 10 + 0.15 * crit10(a.criticality) + (Number(d.exploited ?? 0) > 0 ? 10 : 0)
  }
  return 0.85 * BASE[a.severity] + 0.15 * crit10(a.criticality)
}

/** A fix check (playbooks/learn.ts) found the fix did not work, or the problem came back: it ranks higher within its tier. */
export const FIX_FAILED_BUMP = 15

export function rankScore(a: RankInput): number {
  const exposure = a.internetFacing && !SEVERITY_HAS_EXPOSURE.has(a.type) ? 15 : 0
  const failed = a.details.fix_failed === true ? FIX_FAILED_BUMP : 0
  return Math.round(Math.min(100, baseScore(a) + exposure + failed) * 10) / 10
}

export interface TierReason { text: string; tier: Tier }

/** The rule that set an alert's tier, in plain words. Follows tierOf branch by branch, so the two cannot drift. */
export function tierReason(a: Pick<RankInput, 'type' | 'severity' | 'details'>): TierReason {
  const d = a.details
  if (a.type === 'cti_match') {
    if (d.rule === 'R12') return d.exploited === true
      ? { text: "An advisory names this program's installed version and says it is exploited (P2 rule)", tier: 2 }
      : { text: "An advisory names this program's installed version (P3 rule)", tier: 3 }
    if (d.match_kind === 'watchlist') return { text: 'A watched program is on this device (P4 rule)', tier: 4 }
    return SEVERE.has(a.severity)
      ? { text: 'Threat intelligence matched on this device (P1 rule)', tier: 1 }
      : { text: 'Threat intelligence match rated below high (P4 rule)', tier: 4 }
  }
  // exploited only through a MyCERT advisory the package alert carries (R12 folded in): say so, not "CISA"
  if (isKev(d)) return d.kev === true || Number(d.kev_count ?? 0) > 0
    ? { text: "CVE is on CISA's Known Exploited list (P2 rule)", tier: 2 }
    : { text: "A MyCERT advisory names this program's installed version and says it is exploited (P2 rule)", tier: 2 }
  if (isMalware(d)) return { text: 'An advisory calls this package release malicious (P2 rule)', tier: 2 }
  if (a.type === 'os_patch_missing' && Number(d.exploited ?? 0) > 0) return { text: 'A missing update fixes an exploited vulnerability (P2 rule)', tier: 2 }
  if (a.type === 'cve_detected' && aiUnlikely(d)) return { text: 'AI triage: unlikely exploitable on this host (lowered to P4)', tier: 4 }
  if (a.type === 'cve_detected' && isNameMalware(d)) return { text: "A malware record matches this package's name only (lowered to P4)", tier: 4 }
  if (FIX_TYPES.has(a.type)) return { text: 'A vulnerability or exposure to fix (P3 rule)', tier: 3 }
  if (a.type === 'port_opened' && Number(d.port) in RISKY_PORTS) return { text: `Risky port ${Number(d.port)} open (P3 rule)`, tier: 3 }
  return { text: 'A change to review (P4 rule)', tier: 4 }
}

/** Why an alert has its priority: the tier rule first, then one line per score rule that fired (as rankScore applies them). */
export function priorityReasons(a: RankInput): string[] {
  const d = a.details
  const out = [tierReason(a).text]
  if (a.internetFacing) out.push(SEVERITY_HAS_EXPOSURE.has(a.type) ? 'Device is internet-facing (already in its severity)' : 'Device is internet-facing (+15)')
  if (a.criticality != null && a.criticality >= 8) out.push(`Asset criticality ${a.criticality}/10`)
  if (d.fix_failed === true) out.push(`A fix check failed before (+${FIX_FAILED_BUMP})`)
  if (a.type === 'cve_detected' && a.compositeRiskScore != null) {
    const urgent = isKev(d) || isMalware(d)
    if (d.shape === 'package' && Number(d.fixable_count ?? 1) === 0 && !urgent && !isNameMalware(d)) out.push('No fixed version yet (score halved)')
    const floor = aiLikelyFloor(d)
    if (floor > 0) out.push(`AI triage: likely exploitable on this host (score at least ${floor})`)
  }
  return out
}

/** One number to sort by, higher first: the tier dominates, the score orders within it. */
export function priorityOf(a: RankInput): number {
  return (5 - tierOf(a)) * 1000 + rankScore(a)
}

/** The tier a priority number belongs to. */
export function tierOfPriority(priority: number): Tier {
  const t = 5 - Math.floor(priority / 1000)
  return (t >= 1 && t <= 4 ? t : 4) as Tier
}

export function slaKeyOf(tier: Tier, severity: Severity, internetFacing: boolean): ResolutionKey {
  if (tier === 1) return 'compromise'
  if (tier === 2) return internetFacing ? 'kev_exposed' : 'kev'
  if (tier === 4) return 'review'
  return severity
}

/**
 * Estimated hands-on work to close an alert, in hours: what the SOC reports as workload ("12 hours
 * of fixes due this week"). Planning figures for one device, not measurements; the tenant's own
 * measured time to resolve (median per alert type, services/fixTime.ts) shows how long alerts
 * actually stay open.
 */
export type EffortKey = 'investigate' | 'package' | 'service' | 'windows_update' | 'exposure' | 'hardening' | 'software' | 'review'
export const EFFORT_HOURS: Record<EffortKey, number> = {
  investigate: 4,          // a possible compromise: isolate, examine, clean up
  package: 0.5,            // update one package on one device
  service: 1,              // upgrade a network service (and check it still works)
  windows_update: 1,       // install the update, with a restart
  exposure: 0.5,           // change a setting or close a port
  hardening: 2,            // bring one computer's settings up to the baseline (several checks, a policy or script)
  software: 0.5,           // update or remove watched software
  review: 0.25,            // look at a change and accept it or open a fix
}
export const EFFORT_LABEL: Record<EffortKey, string> = {
  investigate: 'Investigate a possible compromise', package: 'Update a package', service: 'Upgrade a service',
  windows_update: 'Install OS updates (restart)', exposure: 'Fix an exposure', hardening: 'Harden a computer\'s settings',
  // R12 (a program a MyCERT advisory names in an old version) and watched software (R6) both land here
  software: 'Update software an advisory names, or watched software', review: 'Review a change',
}

export function effortKeyOf(a: Pick<RankInput, 'type' | 'severity' | 'details'>): EffortKey {
  if (a.type === 'cti_match') {
    if (a.details.match_kind === 'watchlist') return 'software'
    return tierOf(a) === 1 ? 'investigate' : 'review'
  }
  if (a.type === 'cve_detected') return 'package'
  if (a.type === 'vulnerable_service') return 'service'
  if (a.type === 'os_patch_missing') return 'windows_update'
  if (a.type === 'exposure') return 'exposure'
  if (a.type === 'security_baseline') return 'hardening'
  if (a.type === 'port_opened' && Number(a.details.port) in RISKY_PORTS) return 'exposure'
  return 'review'
}

export type DueStatus = 'on_track' | 'due_soon' | 'overdue'

/** Due date from when the clock started (first seen, or reopened), and its status at `now`:
 *  due soon in the last quarter of the window. */
export function dueOf(start: Date, hours: number, now: Date = new Date()): { dueAt: Date; status: DueStatus } {
  const dueAt = new Date(start.getTime() + hours * 3_600_000)
  const left = dueAt.getTime() - now.getTime()
  const status: DueStatus = left < 0 ? 'overdue' : left <= hours * 3_600_000 / 4 ? 'due_soon' : 'on_track'
  return { dueAt, status }
}
