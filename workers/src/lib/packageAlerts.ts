/**
 * SBOM alerts: one per asset and vulnerable package, with its CVEs inside.
 *
 * Every CVE Grype reports is a finding (table cve_findings, no cap). The alert (events row,
 * type cve_detected, details.shape 'package') is what is triaged, assigned, advised and
 * counted: one per package on an asset, like vulnerable_service (one per device and product)
 * and os_patch_missing (one per device). It replaced one alert per CVE, which put 1,499
 * alerts on one Ubuntu machine for 149 packages and needed a cap that silently dropped CVEs.
 *
 *   key        package type + name (an upgrade that fixes some CVEs keeps the same alert,
 *              assignee and SLA age; several installed copies stay one alert)
 *   severity   the worst CVE's band, at least high when a CVE is on CISA KEV
 *   score      the highest per-CVE composite score (lib/riskScore.ts), so the validated
 *              per-CVE weights still decide; no stored per-CVE score (criticality changes)
 *   fix_to     the version that fixes every CVE that has a fix, on every installed copy
 *
 * Alerts written before this (one per CVE, no details.shape) are "legacy": the first SBOM
 * upload after the change, or scripts/db/convert-package-alerts.mjs, folds each package's
 * legacy rows into one alert, keeping the row with an advisory, an assignee or the oldest
 * age. Pure; tested in packageAlerts.test.ts.
 *
 * Fewer alerts (21 Dec 2026, docs/plans/2026-12-21-ai-alert-triage.md; the lab Ubuntu server had 278):
 *   source     a distribution package (deb, rpm, apk) is grouped by the source package it was
 *              built from (the agent's source_name): bpftool, linux-perf and linux-modules-* are
 *              one `linux` alert, util-linux's 15 binaries one; details.binary_packages lists them.
 *              Older per-binary alerts of a source fold into its alert on the next upload.
 *   no fix     a package none of whose live CVEs has a fix, none on KEV and none named by threat
 *              intel, raises no alert (tenants.no_fix_alerts turns that off): its findings are kept
 *              without one, and an open alert is resolved until a fix or an exploit appears.
 */
import { computeRiskScore, type Severity } from './riskScore'
import { compareVersions } from './exposure'
import { fixTarget } from './fixTarget'
import { storedTriage, type StoredTriage } from './aiTriage'
import { storedAdvisories, type CarriedAdvisory } from './advisoryProducts'
import { isMalwareFinding, malwareFindingScope } from './maliciousPackages'
import { isRuleTriage, ruleTriage, type HostFacts, type Knowledge } from './packageTriage'

export const PACKAGE_SHAPE = 'package'
export const MAX_TOP_CVES = 10
export const MAX_INSTALLED_VERSIONS = 20

export type AlertStatus = 'open' | 'in_progress' | 'resolved' | 'false_positive' | 'accepted_risk'

/** One CVE on one installed version of a package (a cve_findings row, without ids). */
export interface Finding {
  cveId: string
  advisoryId: string | null
  packageType: string | null
  packageName: string
  /** The source package of a distribution package (Debian `upstream`); absent: the package is its own source */
  sourceName?: string | null
  packageVersion: string
  severity: Severity
  cvss: number
  epss: number | null              // null: FIRST.org not asked yet (scores treat it as 0)
  fixVersions: string[]
  cweIds: string[]
  description: string
  kev: boolean
  hasCtiMatch: boolean
  tiEventTitles: string[]
  dismissed: boolean
}

export interface TopCve { id: string; cvss: number; epss: number; kev: boolean; fix: string | null }

export interface PackageDetails {
  shape: typeof PACKAGE_SHAPE
  package_type: string | null
  package_name: string
  package_version: string                                     // oldest installed: stable between scans
  installed_versions: { version: string; cves: number }[]
  /** The installed packages of the source behind the alert (one entry for a package that is its own source) */
  binary_packages: { name: string; versions: string[] }[]
  cve_count: number
  kev_count: number
  cti_count: number
  fixable_count: number
  no_fix_count: number
  max_cvss: number
  max_epss: number
  kev: boolean
  has_cti_match: boolean
  fix_to: string | null
  top_cves: TopCve[]
  ti_event_titles: string[]
  cwe_ids: string[]
  /** the offline AI triage verdict (lib/aiTriage.ts StoredTriage), kept across scans; or, with run 'rule', the provisional
   *  verdict of the package knowledge rules (lib/packageTriage.ts), worked out again on every scan */
  ai_triage?: StoredTriage
  /** MyCERT advisories that name this program in this version without a CVE to link them (rule R12 folded into this
   *  alert by services/advisoryProducts.ts), kept across scans; one that says the flaw is exploited makes it P2 */
  advisories?: CarriedAdvisory[]
  /** an advisory says the package itself is malicious (lib/maliciousPackages.ts isMalwareFinding): never "wait for a fix" */
  malware: boolean
  /** 'version': the advisory lists bad releases and this is one (remove it, P2); 'name': it covers every version of the
   *  name, so it may be another product's package of the same name (check where it comes from, P4); null: not malware */
  malware_scope: 'version' | 'name' | null
}

export interface PackageSummary { severity: Severity; score: number; details: PackageDetails }

const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 }
const BY_RANK: Severity[] = ['low', 'medium', 'high', 'critical']

export const packageKey = (type: string | null | undefined, name: string) => `${(type ?? '').toLowerCase()}::${name}`
export const findingKey = (f: Pick<Finding, 'cveId' | 'packageName' | 'packageVersion'>) =>
  `${f.cveId}::${f.packageName}::${f.packageVersion}`

/** Package types whose packages are built from a source package that one upgrade fixes together */
const DISTRO_TYPES = new Set(['deb', 'rpm', 'apk'])
export const MAX_BINARY_PACKAGES = 40

/** The name the alert carries: a distribution package's source, else the package itself. */
export const groupName = (f: Pick<Finding, 'packageType' | 'packageName' | 'sourceName'>) =>
  f.sourceName && DISTRO_TYPES.has((f.packageType ?? '').toLowerCase()) ? f.sourceName : f.packageName
/** The alert a finding belongs to: one per source package (distribution packages) or package. */
export const groupKey = (f: Pick<Finding, 'packageType' | 'packageName' | 'sourceName'>) => packageKey(f.packageType, groupName(f))

/** The smallest version above `installed` that fixes this CVE, or null. */
const fixFor = (installed: string, fixVersions: string[]) => fixTarget(installed, [fixVersions]).to

/** A fix for this CVE exists for the installed version. */
export const hasFix = (f: Pick<Finding, 'packageVersion' | 'fixVersions'>) => fixFor(f.packageVersion, f.fixVersions) !== null

/** The resolution note of an alert closed because nothing can be done yet; a fix or an exploit opens it again. */
export const NO_FIX_NOTE = 'No fix available yet: tracked as a finding until the distribution ships one (the alert opens again when a fix or an exploit appears)'

/**
 * The alert for one package from its findings (all the same package, at least one).
 * `criticality` is the asset's (1-10) for the composite score. Pure.
 */
export function summarisePackage(findings: Finding[], criticality: number): PackageSummary {
  if (findings.length === 0) throw new Error('summarisePackage needs at least one finding')
  const first = findings[0]!
  const cves = new Map<string, { cvss: number; epss: number; kev: boolean; cti: boolean; fix: string | null; fixable: boolean; score: number; sev: number; malware: boolean }>()
  const versions = new Map<string, { cves: Set<string>; fixLists: string[][] }>()
  const titles: string[] = []
  const cwes: string[] = []
  const binaries = new Map<string, Set<string>>()
  for (const f of findings) {
    binaries.set(f.packageName, (binaries.get(f.packageName) ?? new Set<string>()).add(f.packageVersion))
    const epss = f.epss ?? 0
    const score = computeRiskScore(f.cvss, epss, criticality, f.hasCtiMatch)
    const fix = fixFor(f.packageVersion, f.fixVersions)
    const sev = SEVERITY_RANK[f.severity]
    const malware = isMalwareFinding(f)
    const c = cves.get(f.cveId)
    cves.set(f.cveId, c ? {
      cvss: Math.max(c.cvss, f.cvss), epss: Math.max(c.epss, epss), kev: c.kev || f.kev, cti: c.cti || f.hasCtiMatch,
      // the fix of the oldest copy matters most; keep the highest so every copy is covered
      fix: c.fix && fix ? (compareVersions(fix, c.fix) > 0 ? fix : c.fix) : (c.fix ?? fix),
      fixable: c.fixable || fix !== null, score: Math.max(c.score, score), sev: Math.max(c.sev, sev), malware: c.malware || malware,
    } : { cvss: f.cvss, epss, kev: f.kev, cti: f.hasCtiMatch, fix, fixable: fix !== null, score, sev, malware })
    const v = versions.get(f.packageVersion) ?? { cves: new Set<string>(), fixLists: [] }
    v.cves.add(f.cveId)
    v.fixLists.push(f.fixVersions)
    versions.set(f.packageVersion, v)
    for (const t of f.tiEventTitles) if (!titles.includes(t) && titles.length < 3) titles.push(t)
    for (const w of f.cweIds) if (!cwes.includes(w) && cwes.length < 10) cwes.push(w)
  }
  const all = [...cves.entries()]
  const kevCount = all.filter(([, c]) => c.kev).length
  // What ranks the alert (severity, score, the CVSS/EPSS columns, the CVEs it leads with): the CVEs its fix addresses,
  // and any exploited, named by threat intel or malware, as a package with nothing to fix is tracked as a finding, not
  // alerted (NO_FIX_NOTE). A CVE with no fix stays counted and listed; it just does not set the rank. Firefox 150.0 on
  // LAB-WIN11 (2 Jan): two 2007 NVD records that match every Firefox version, with no fix, set its score and its "29%
  // exploit chance". With nothing actionable at all, every CVE ranks it, as before (and the score is halved elsewhere).
  const actionableCve = (c: { fixable: boolean; kev: boolean; cti: boolean; malware: boolean }) => c.fixable || c.kev || c.cti || c.malware
  const ranked = all.some(([, c]) => actionableCve(c)) ? all.filter(([, c]) => actionableCve(c)) : all
  let rank = Math.max(...ranked.map(([, c]) => c.sev))
  if (kevCount > 0) rank = Math.max(rank, SEVERITY_RANK.high)

  const ordered = [...versions.keys()].sort(compareVersions)
  let fixTo: string | null = null
  for (const ver of ordered) {
    const to = fixTarget(ver, versions.get(ver)!.fixLists).to
    if (to && (fixTo === null || compareVersions(to, fixTo) > 0)) fixTo = to
  }
  const fixable = all.filter(([, c]) => c.fixable).length
  const top = [...ranked]
    .sort(([ia, a], [ib, b]) => Number(b.kev) - Number(a.kev) || b.score - a.score || b.cvss - a.cvss || ia.localeCompare(ib))
    .slice(0, MAX_TOP_CVES)
    .map(([id, c]) => ({ id, cvss: c.cvss, epss: c.epss, kev: c.kev, fix: c.fix }))

  return {
    severity: BY_RANK[rank]!,
    score: Math.max(...ranked.map(([, c]) => c.score)),
    details: {
      shape: PACKAGE_SHAPE,
      package_type: first.packageType,
      package_name: groupName(first),
      package_version: ordered[0] ?? first.packageVersion,
      installed_versions: ordered.slice(0, MAX_INSTALLED_VERSIONS).map((version) => ({ version, cves: versions.get(version)!.cves.size })),
      binary_packages: [...binaries.entries()].sort(([a], [b]) => a.localeCompare(b)).slice(0, MAX_BINARY_PACKAGES)
        .map(([name, vs]) => ({ name, versions: [...vs].sort(compareVersions) })),
      cve_count: cves.size,
      kev_count: kevCount,
      cti_count: all.filter(([, c]) => c.cti).length,
      fixable_count: fixable,
      no_fix_count: cves.size - fixable,
      max_cvss: Math.max(...ranked.map(([, c]) => c.cvss)),
      max_epss: Math.max(...ranked.map(([, c]) => c.epss)),
      kev: kevCount > 0,
      has_cti_match: all.some(([, c]) => c.cti),
      fix_to: fixTo,
      top_cves: top,
      ti_event_titles: titles,
      cwe_ids: cwes,
      malware: findings.some(isMalwareFinding),
      malware_scope: !findings.some(isMalwareFinding) ? null
        : findings.some((f) => isMalwareFinding(f) && malwareFindingScope(f.fixVersions) === 'version') ? 'version' : 'name',
    },
  }
}

// ── Legacy alerts (one per CVE) ──────────────────────────────────────────────

export const isPackageAlert = (details: unknown) => (details as { shape?: unknown } | null)?.shape === PACKAGE_SHAPE

/** The package key of any cve_detected alert, legacy or package. */
export function alertKey(details: Record<string, unknown>): string | null {
  const name = details['package_name']
  return typeof name === 'string' && name ? packageKey(details['package_type'] as string | null, name) : null
}

/** The findings a legacy alert stands for: its CVE on each installed version it lists. */
export function legacyFindings(details: Record<string, unknown>, severity: Severity): Finding[] {
  const cveId = details['cve_id']
  const name = details['package_name']
  if (typeof cveId !== 'string' || !cveId || typeof name !== 'string' || !name) return []
  const strs = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [])
  const listed = Array.isArray(details['affected_versions']) ? details['affected_versions'] as { version?: unknown; fix_versions?: unknown }[] : []
  const copies = listed.filter((a) => typeof a?.version === 'string' && a.version)
    .map((a) => ({ version: a.version as string, fix: strs(a.fix_versions) }))
  if (copies.length === 0) copies.push({ version: String(details['package_version'] ?? ''), fix: strs(details['fix_versions']) })
  return copies.map((c) => ({
    cveId, advisoryId: (details['advisory_id'] as string | null) ?? null,
    packageType: (details['package_type'] as string | null) ?? null, packageName: name, packageVersion: c.version,
    severity, cvss: Number(details['cvss_base_score'] ?? 0) || 0, epss: Number(details['epss_score'] ?? 0) || 0,
    fixVersions: c.fix, cweIds: strs(details['cwe_ids']), description: String(details['description'] ?? '').slice(0, 500),
    kev: details['kev'] === true, hasCtiMatch: details['has_cti_match'] === true,
    tiEventTitles: strs(details['ti_event_titles']).slice(0, 3), dismissed: false,
  }))
}

// ── The plan for one asset ───────────────────────────────────────────────────

export interface ExistingAlert {
  eventId: string
  status: AlertStatus
  severity: Severity
  details: Record<string, unknown>
  firstSeen: Date
  assignedTo: string | null
  hasLiveAdvisory: boolean
  /** CVE ids the alert held before this run (package alerts: its findings; legacy: its cve_id). */
  knownCves: string[]
  /** Why it was closed (resolution_note); a no-fix resolution reopens with "a fix is available" */
  resolutionNote?: string | null
}

export interface AlertWrite {
  eventId: string
  isNew: boolean
  key: string
  severity: Severity
  score: number
  details: PackageDetails
  /** set when the status changes (new alerts are open) */
  status?: 'open' | 'in_progress'
  note?: string
}

export interface PackagePlan {
  /** package alerts to insert or refresh (packages with findings now) */
  alerts: AlertWrite[]
  /** active alerts whose package has no vulnerability left (or only dismissed ones) */
  resolve: { eventId: string; note: string }[]
  /** legacy rows folded into the kept alert of their package; move = carry its live advisory over */
  merge: { from: string; into: string; moveAdvisory: boolean }[]
  /** finding key → the alert it belongs to (null: tracked without an alert, nothing to do yet) */
  owner: Map<string, string | null>
  /** findings to mark dismissed (CVEs closed as false positive / accepted risk one by one before) */
  dismiss: Set<string>
}

const STATUS_RANK: Record<AlertStatus, number> = { false_positive: 0, accepted_risk: 1, resolved: 2, open: 3, in_progress: 4 }
const active = (s: AlertStatus) => s === 'open' || s === 'in_progress'

/** The row that stays the package's alert: a package alert, then one with an advisory, one being
 *  worked on, one assigned, then the oldest (keeps the SLA age). */
export function chooseKept(rows: ExistingAlert[]): ExistingAlert {
  return [...rows].sort((a, b) =>
    Number(isPackageAlert(b.details)) - Number(isPackageAlert(a.details))
    || Number(b.hasLiveAdvisory) - Number(a.hasLiveAdvisory)
    || Number(b.status === 'in_progress') - Number(a.status === 'in_progress')
    || Number(b.assignedTo !== null) - Number(a.assignedTo !== null)
    || a.firstSeen.getTime() - b.firstSeen.getTime()
    || a.eventId.localeCompare(b.eventId))[0]!
}

/**
 * What to write for one asset. `findings` are the vulnerabilities present now (deduplicated by
 * finding key; `dismissed` as stored); `existing` every cve_detected alert of the asset. Pure.
 *
 *  - a package with findings and no alert gets a new one (open);
 *  - an open / in-progress alert is refreshed; a resolved one reopens (the fix did not take);
 *  - false positive / accepted risk stay closed unless a CVE it did not hold before is on KEV;
 *  - an active alert whose package has nothing left (or only dismissed CVEs) is resolved;
 *  - legacy rows of a package fold into one alert; CVEs a person closed one by one inside a
 *    package that is still open become dismissed findings;
 *  - distribution packages are grouped by source package, and an older alert of one of its
 *    binaries folds into the source's alert;
 *  - unless `noFixAlerts`, a package with nothing fixable, exploited or named by threat intel
 *    raises no alert (its findings have no owner), an active alert of it is resolved (NO_FIX_NOTE),
 *    and a resolved one stays resolved until a fix or an exploit appears.
 */
export function planPackageAlerts(input: {
  findings: Finding[]
  existing: ExistingAlert[]
  criticality: number
  newId: () => string
  /** tenants.no_fix_alerts: raise alerts for packages with no fix too (true keeps the behaviour before 21 Dec) */
  noFixAlerts?: boolean
  /** the device's inventory facts for the package knowledge rules (lib/packageTriage.ts); absent: a stored rule verdict
   *  stays as it is, none is added. null: the device has no inventory, so no rule verdict */
  host?: HostFacts | null
  /** the knowledge the rules read (tests); default src/data/packageTriage.json */
  knowledge?: Knowledge
  now?: Date
}): PackagePlan {
  const plan: PackagePlan = { alerts: [], resolve: [], merge: [], owner: new Map(), dismiss: new Set() }
  const noFixAlerts = input.noFixAlerts ?? true
  const at = (input.now ?? new Date()).toISOString()

  // An older alert of a binary package belongs to its source's alert now
  const toGroup = new Map<string, string>()
  for (const f of input.findings) {
    const own = packageKey(f.packageType, f.packageName)
    const grouped = groupKey(f)
    if (own !== grouped) toGroup.set(own, grouped)
  }

  // Existing alerts by package: the kept row, the group's most active status, the CVEs it held.
  type Group = { rows: ExistingAlert[]; kept: ExistingAlert; status: AlertStatus; known: Set<string>; closedCves: Set<string> }
  const groups = new Map<string, Group>()
  const byKey = new Map<string, ExistingAlert[]>()
  for (const e of input.existing) {
    const own = alertKey(e.details)
    if (!own) continue
    const key = toGroup.get(own) ?? own
    byKey.set(key, [...(byKey.get(key) ?? []), e])
  }
  for (const [key, rows] of byKey) {
    const kept = chooseKept(rows)
    const status = rows.reduce<AlertStatus>((s, r) => (STATUS_RANK[r.status] > STATUS_RANK[s] ? r.status : s), 'false_positive')
    const known = new Set(rows.flatMap((r) => r.knownCves))
    // a legacy CVE someone closed as not a problem, while the package's alert stays open
    const closedCves = new Set(rows.filter((r) => !isPackageAlert(r.details) && (r.status === 'false_positive' || r.status === 'accepted_risk'))
      .map((r) => String(r.details['cve_id'] ?? '')).filter(Boolean))
    groups.set(key, { rows, kept, status, known, closedCves })
  }
  // Fold a package's other rows into its kept one (only for packages this run touches: closed
  // history of a package that is gone stays as it was).
  const fold = (g: Group) => {
    let advisoryTaken = g.kept.hasLiveAdvisory
    for (const r of g.rows) {
      if (r === g.kept) continue
      const moveAdvisory = !advisoryTaken && r.hasLiveAdvisory
      if (moveAdvisory) advisoryTaken = true
      plan.merge.push({ from: r.eventId, into: g.kept.eventId, moveAdvisory })
    }
  }

  const present = new Map<string, Finding[]>()
  for (const f of input.findings) {
    const key = groupKey(f)
    present.set(key, [...(present.get(key) ?? []), f])
  }

  for (const [key, all] of present) {
    const g = groups.get(key)
    const keepOpen = g && active(g.status)
    const dismissed = (f: Finding) => f.dismissed || (!!g && keepOpen === true && g.closedCves.has(f.cveId))
    for (const f of all) if (!f.dismissed && dismissed(f)) plan.dismiss.add(findingKey(f))
    const live = all.filter((f) => !dismissed(f))
    // Something a person can act on: a fix to install, an exploit / threat intel that makes it urgent anyway, or
    // malware, which never gets a fix: it is removed
    const actionable = noFixAlerts || live.some((f) => f.kev || f.hasCtiMatch || hasFix(f) || isMalwareFinding(f))
    if (!g && !actionable) {
      for (const f of all) plan.owner.set(findingKey(f), null)
      continue
    }
    const summary = summarisePackage(live.length ? live : all, input.criticality)
    const eventId = g?.kept.eventId ?? input.newId()
    for (const f of all) plan.owner.set(findingKey(f), eventId)
    const write: AlertWrite = { eventId, isNew: !g, key, ...summary }
    // an offline AI verdict stays on the alert across scans (its cve_count tells when the CVEs changed since); without
    // one, the package knowledge rules may give a provisional verdict from this device's facts, checked again every scan
    const ai = g ? storedTriage(g.kept.details) : null
    const verdict = ai && !isRuleTriage(ai) ? ai
      : input.host === undefined ? ai
      : ruleTriage({ key, binaries: summary.details.binary_packages.map((b) => b.name), cveIds: live.map((f) => f.cveId),
          urgent: summary.details.kev || summary.details.has_cti_match || summary.details.malware,
          host: input.host, knowledge: input.knowledge, at, previous: ai })
    if (verdict) write.details = { ...summary.details, ai_triage: verdict }
    // the advisories R12 folded into this alert stay until R12's next match decides again (services/advisoryProducts.ts)
    const carried = g ? storedAdvisories(g.kept.details) : null
    if (carried) write.details = { ...write.details, advisories: carried }
    if (g) fold(g)

    if (!g) {
      write.status = 'open'
    } else if (live.length === 0) {
      if (active(g.status)) plan.resolve.push({ eventId, note: 'Auto-resolved: only CVEs marked not applicable remain' })
    } else if (!actionable) {
      if (active(g.status)) plan.resolve.push({ eventId, note: NO_FIX_NOTE })
    } else if (g.status === 'resolved') {
      write.status = 'open'
      const waited = (g.kept.resolutionNote ?? '').startsWith(NO_FIX_NOTE.slice(0, 22))
      const exploited = live.find((f) => f.kev)
      const malware = live.find(isMalwareFinding)
      write.note = malware ? (summary.details.malware_scope === 'version'
          ? `Reopened: ${malware.cveId} says this release is malware: remove it`
          : `Reopened: ${malware.cveId} names a malicious package of this name: check where it comes from`)
        : !waited ? 'Reopened: the package is still vulnerable in the latest SBOM'
        : exploited ? `Reopened: ${exploited.cveId} in this package is exploited in the wild (CISA KEV)`
        : summary.details.fix_to ? `Reopened: a fix is available now (upgrade to ${summary.details.fix_to})`
        : live.some((f) => f.hasCtiMatch) ? 'Reopened: threat intelligence names a CVE in this package'
        : 'Reopened: a fix is available now'
    } else if (!active(g.status) && ai?.closed && g.kept.status === 'accepted_risk' && live.some((f) => f.kev || f.hasCtiMatch)) {
      // closed by the AI as unlikely here, but exploited or named by intel now: a person decides again
      const hit = live.find((f) => f.kev) ?? live.find((f) => f.hasCtiMatch)!
      write.status = 'open'
      write.note = `Reopened: AI triage closed it as unlikely to be exploitable here, but ${hit.cveId} is now `
        + (hit.kev ? 'exploited in the wild (CISA KEV)' : 'named by threat intelligence')
      write.details = summary.details                          // the verdict no longer stands
    } else if (!active(g.status)) {
      const newKev = live.find((f) => f.kev && !g.known.has(f.cveId))
      if (newKev) {
        write.status = 'open'
        write.note = `Reopened: ${newKev.cveId}, new in this package, is exploited in the wild (CISA KEV)`
      }
    } else if (g.kept.status !== g.status) {
      write.status = g.status as 'open' | 'in_progress'    // a folded legacy group keeps its most active status
    }
    plan.alerts.push(write)
  }

  for (const [key, g] of groups) {
    if (!present.has(key) && active(g.status)) {
      fold(g)
      plan.resolve.push({ eventId: g.kept.eventId, note: 'Auto-resolved: no known vulnerability left in this package in the latest SBOM' })
    }
  }
  return plan
}
