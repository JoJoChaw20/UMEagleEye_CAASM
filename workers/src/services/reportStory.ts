/**
 * services/reportStory.ts — the facts behind the security posture report, in the order an
 * IT security admin decides in:
 *
 *   1. verdict      how bad is it, in one sentence, and the numbers that justify it
 *   2. actions      what to do first: the top fixes, ranked like the Alerts page (priorityExpr),
 *                   CVE alerts grouped into one upgrade per package and asset
 *   3. hotspots     where the risk sits: assets with the most open critical/high alerts
 *   4. changes      what changed in the reporting period (opened, closed, new devices, ports)
 *   5. progress     remediation: advisories by status, SLA breaches, unowned critical alerts
 *   6. coverage     what the numbers cannot see: assets without an SBOM, not seen recently
 *
 * Every query is scoped to one tenant (or none for the platform superadmin's all-tenant view).
 */
import { and, eq, gte, or, sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, descPg } from '../db/d1Sql'
import { advisories, assets, events } from '../db/schema.d1'
import { isOpenEvent } from '../lib/eventStatus'
import { dueAtExpr, dueStatusExpr, priorityExpr, tierExpr } from '../lib/priority'
import { DIRECT_INTEL, KEV_ALERT, isDirectIntel, isKevAlert, kbLabel } from '../lib/alertSignals'
import { fixTarget } from '../lib/fixTarget'
import { isPackageAlert } from '../lib/packageAlerts'
import { ACTIVE_ADVISORY_STATUSES, advisoryInTenant } from '../lib/advisoryScope'
import { shortDate, type Lang } from '../lib/language'
import { storyText, type StoryText } from '../lib/storyText'
import { inService } from '../lib/assetLifecycle'
import { coverageFindings } from './coverageFindings'

export const PERIOD_DAYS: Record<string, number> = { weekly: 7, monthly: 30, executive: 30 }

export interface ReportAction {
  rank: number
  action: string
  asset: string
  ip: string | null
  why: string[]
  severity: string
  // the alert's fix-time target (lib/alertRank.ts): "12 Dec", or "3 days overdue"
  due: string
  due_at: string | null
  due_status: string | null
  tier: number
  owner: string | null
  assigned: boolean
}

/** PURE. The due date as a report shows it, in the report's language. */
export function dueLabel(dueAt: Date | string | null, status: string | null, now: Date = new Date(), lang: Lang = 'en'): string {
  if (!dueAt) return '—'
  const d = new Date(dueAt)
  const T = storyText(lang)
  if (status === 'overdue') return T.overdue(Math.max(1, Math.floor((now.getTime() - d.getTime()) / 86400_000)))
  const hoursLeft = (d.getTime() - now.getTime()) / 3600_000
  if (hoursLeft < 48) return T.inHours(Math.max(1, Math.round(hoursLeft)))
  return shortDate(d, lang)
}

const num = (v: unknown): number | null => (v == null || v === '' || Number.isNaN(Number(v)) ? null : Number(v))

function actionText(T: StoryText, type: string, d: Record<string, unknown>, group?: { pkg: string; to: string | null; count: number }): string {
  if (group) return group.to ? T.upgrade(group.pkg, group.to, group.count) : T.mitigate(group.pkg, group.count)
  switch (type) {
    case 'port_opened': return T.portOpened(d.port, d.protocol)
    case 'new_device': return T.newDevice
    case 'cti_match': return T.ctiMatch
    case 'vulnerable_service': return T.vulnerableService(String(d.product ?? 'the service'), d.version ? String(d.version) : '', d.port, d.cve_count, d.kev_count)
    case 'exposure': return T.exposure(d.title ? String(d.title) : '', d.port, String(d.fix ?? '').slice(0, 160))
    case 'os_patch_missing': return d.platform === 'linux' ? T.linuxUpdates(d.updates) : T.windowsUpdates(kbLabel(d.kb) ? kbLabel(d.kb)!.slice(0, 40) : null)
    case 'security_baseline': return T.baseline(d.failed, d.percent, d.target)
    case 'retired_active': return d.source === 'inventory'
      ? T.retiredMarked(String(d.status_label ?? d.status ?? 'Retired'))
      : T.retiredActive(String(d.tool ?? 'the asset register'), String(d.status_label ?? d.status ?? 'retired'))
    case 'version_downgrade': return T.downgrade(String(d.changed_attribute ?? 'a component'), d.from, d.to)
    case 'config_change': return T.configChange(d.changed_attribute)
    default: return T.review(type)
  }
}

function whyAndDue(T: StoryText, lang: Lang, type: string, severity: string, d: Record<string, unknown>, a: {
  isInternetFacing: boolean | null; criticalityScore: number | null; dueAt?: string | Date | null; dueStatus?: string | null; tier?: number | null
}) {
  const why: string[] = []
  const kev = isKevAlert(d)
  const ti = isDirectIntel(type, d)
  // an SBOM package alert keeps its worst CVE's values as max_epss / max_cvss
  const epss = num(d.max_epss) ?? num(d.epss_score) ?? 0
  const cvss = num(d.max_cvss) ?? num(d.cvss_base_score)
  if (kev) why.push(T.why.kev)
  if (ti) why.push(T.why.intel)
  if (type === 'os_patch_missing' && (num(d.exploited) ?? 0) > 0) why.push(T.why.patchExploited)
  if (epss >= 0.1) why.push(`EPSS ${Math.round(epss * 100)}%`)
  if (cvss != null && cvss >= 9) why.push(`CVSS ${cvss}`)
  if (a.isInternetFacing) why.push(T.why.internet)
  if ((a.criticalityScore ?? 0) >= 8) why.push(T.why.critical(a.criticalityScore ?? 0))
  if (why.length === 0) why.push(T.why.severity(severity))
  // when it is due comes from the fix-time policy (lib/priority.ts dueAtExpr), not from here
  const due = dueLabel(a.dueAt ?? null, a.dueStatus ?? null, new Date(), lang)
  return { why, due, due_at: a.dueAt ? new Date(a.dueAt).toISOString() : null, due_status: a.dueStatus ?? null, tier: Number(a.tier ?? 4) }
}

/** lang: the report's language (lib/language.ts); English by default. */
export async function buildReportStory(db: DB, tenantId: string | undefined, reportType: string, lang: Lang = 'en') {
  const T = storyText(lang)
  const label = (a: { hostname: string | null; ipAddress: string | null }) => a.hostname || a.ipAddress || T.unknownAsset
  const days = PERIOD_DAYS[reportType] ?? 30
  const now = new Date()
  const since = new Date(now.getTime() - days * 86400_000)
  const sinceIso = since.toISOString()     // a raw sql parameter is never a Date
  const af: SQL | undefined = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const advTenant = tenantId ? advisoryInTenant(db, tenantId) : undefined
  const open = isOpenEvent()

  const [prio, risk, period, hotspots, coverage, advStatus, advResolved, slaList, slaTotal] = await Promise.all([
    // the open alerts in Alerts-page order (KEV, threat intel, risk, exposure, criticality)
    db.select({
      type: events.eventType, severity: events.severity, details: events.details, assignedTo: events.assignedTo,
      assetId: assets.assetId, hostname: assets.hostname, ipAddress: assets.ipAddress, owner: assets.owner,
      isInternetFacing: assets.isInternetFacing, criticalityScore: assets.criticalityScore,
      dueAt: dueAtExpr, dueStatus: dueStatusExpr, tier: tierExpr,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(af, open)).orderBy(descPg(priorityExpr), descPg(events.firstSeen)).limit(400),
    // how bad: one row of counts over the open alerts
    db.select({
      critical: sql<number>`count(*) FILTER (WHERE ${events.severity} = 'critical')`,
      high: sql<number>`count(*) FILTER (WHERE ${events.severity} = 'high')`,
      medium: sql<number>`count(*) FILTER (WHERE ${events.severity} = 'medium')`,
      low: sql<number>`count(*) FILTER (WHERE ${events.severity} = 'low')`,
      // Exploited: a package alert's kev flag, or a vulnerable service with a KEV CVE (kev_count)
      kev: sql<number>`count(*) FILTER (WHERE ${KEV_ALERT})`,
      // Threat intel seen on a host (an indicator match or sighting). A watchlist hit (software a
      // threat event watches is installed) is not evidence of a threat, so it is not counted here.
      threat_intel: sql<number>`count(*) FILTER (WHERE ${DIRECT_INTEL})`,
      // Each alert once, however many of the two it is (a KEV CVE is also named by the KEV feed)
      exploited_or_intel: sql<number>`count(*) FILTER (WHERE ${KEV_ALERT} OR ${DIRECT_INTEL})`,
      exposed_assets: sql<number>`count(DISTINCT ${assets.assetId}) FILTER (WHERE ${assets.isInternetFacing} AND ${events.severity} IN ('critical', 'high'))`,
      affected_assets: sql<number>`count(DISTINCT ${assets.assetId}) FILTER (WHERE ${events.severity} IN ('critical', 'high'))`,
      unassigned_critical: sql<number>`count(*) FILTER (WHERE ${events.severity} = 'critical' AND ${events.assignedTo} IS NULL)`,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(and(af, open)),
    // what changed in the period
    db.select({
      opened: sql<number>`count(*) FILTER (WHERE ${events.firstSeen} >= ${sinceIso})`,
      closed: sql<number>`count(*) FILTER (WHERE ${events.resolvedAt} >= ${sinceIso} AND ${events.status} IN ('resolved', 'false_positive', 'accepted_risk'))`,
      new_devices: sql<number>`count(*) FILTER (WHERE ${events.eventType} = 'new_device' AND ${events.firstSeen} >= ${sinceIso})`,
      new_ports: sql<number>`count(*) FILTER (WHERE ${events.eventType} = 'port_opened' AND ${events.firstSeen} >= ${sinceIso})`,
      new_critical: sql<number>`count(*) FILTER (WHERE ${events.severity} = 'critical' AND ${events.firstSeen} >= ${sinceIso})`,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(af, or(gte(events.firstSeen, since), gte(events.resolvedAt, since)))),
    // where the risk sits
    db.select({
      hostname: assets.hostname, ipAddress: assets.ipAddress, deviceType: assets.deviceType, owner: assets.owner,
      isInternetFacing: assets.isInternetFacing, criticalityScore: assets.criticalityScore,
      critical: sql<number>`count(*) FILTER (WHERE ${events.severity} = 'critical')`,
      high: sql<number>`count(*) FILTER (WHERE ${events.severity} = 'high')`,
      total: sql<number>`count(*)`,
      kev: sql<number>`count(*) FILTER (WHERE ${KEV_ALERT})`,
      cveChecked: sql<boolean>`EXISTS (SELECT 1 FROM sboms s WHERE s.asset_id = assets.asset_id)`,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(af, open))
      .groupBy(assets.assetId)
      .orderBy(descPg(sql`count(*) FILTER (WHERE ${KEV_ALERT})`),
        descPg(sql`count(*) FILTER (WHERE ${events.severity} = 'critical')`),
        descPg(sql`count(*) FILTER (WHERE ${events.severity} = 'high')`), descPg(assets.criticalityScore))
      .limit(8),
    // what the report cannot see
    db.select({
      total: sql<number>`count(*)`,
      cve_checked: sql<number>`count(*) FILTER (WHERE EXISTS (SELECT 1 FROM sboms s WHERE s.asset_id = assets.asset_id))`,
      with_agent: sql<number>`count(*) FILTER (WHERE EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = assets.asset_id))`,
    }).from(assets).where(and(af, inService())),   // retired, lost and disposed assets do not count
    // remediation progress
    db.select({ status: advisories.status, n: sql<number>`count(*)` }).from(advisories)
      .where(advTenant).groupBy(advisories.status),
    db.select({ n: sql<number>`count(*)` }).from(advisories)
      .where(and(advTenant, eq(advisories.status, 'resolved'), gte(advisories.resolvedAt, since))),
    // open alerts past their fix-time target (lib/alertRank.ts), the longest overdue first
    db.select({
      type: events.eventType, details: events.details, assignedTo: events.assignedTo, dueAt: dueAtExpr,
      hostname: assets.hostname, ipAddress: assets.ipAddress,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(af, open, sql`${NOW_ISO} > ${dueAtExpr}`))
      .orderBy(sql`${dueAtExpr}`).limit(5),
    db.select({ n: sql<number>`count(*)` }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(af, open, sql`${NOW_ISO} > ${dueAtExpr}`)),
  ])
  // the coverage findings (services/coverageFindings.ts): the same numbers as the dashboard and Inventory
  const findings = await coverageFindings(db, tenantId, now)

  // ── top actions: one per CVE package and asset, one per other alert ──
  const actions: ReportAction[] = []
  const grouped = new Map<string, { idx: number; installed: string | null; fixes: unknown[]; count: number }>()
  for (const r of prio) {
    const d = (r.details ?? {}) as Record<string, unknown>
    // an SBOM package alert is already one package with its CVEs and fix target
    if (r.type === 'cve_detected' && isPackageAlert(d)) {
      if (actions.length >= 8) continue
      const { why, ...dueInfo } = whyAndDue(T, lang, r.type, r.severity, d, r)
      const ver = typeof d.package_version === 'string' ? ` ${d.package_version}` : ''
      actions.push({
        rank: actions.length + 1, asset: label(r), ip: r.hostname ? r.ipAddress : null,
        // "fixes N": the CVEs the target fixes; with no target, how many are waiting for one
        action: actionText(T, 'cve_detected', {}, typeof d.fix_to === 'string' && d.fix_to
          ? { pkg: `${String(d.package_name ?? '')}${ver}`, to: d.fix_to, count: num(d.fixable_count) ?? 1 }
          : { pkg: `${String(d.package_name ?? '')}${ver}`, to: null, count: num(d.cve_count) ?? 1 }),
        why, severity: r.severity, ...dueInfo, owner: r.owner?.trim() || null, assigned: !!r.assignedTo,
      })
      continue
    }
    const pkg = r.type === 'cve_detected' && typeof d.package_name === 'string' ? d.package_name : null
    const key = pkg ? `${r.assetId}|${pkg}` : null
    if (key && grouped.has(key)) {
      const g = grouped.get(key)!
      g.fixes.push(d.fix_versions)
      g.count++
      continue
    }
    if (actions.length >= 8) continue
    const { why, ...dueInfo } = whyAndDue(T, lang, r.type, r.severity, d, r)
    actions.push({
      rank: actions.length + 1, action: actionText(T, r.type, d), asset: label(r), ip: r.hostname ? r.ipAddress : null,
      why, severity: r.severity, ...dueInfo, owner: r.owner?.trim() || null, assigned: !!r.assignedTo,
    })
    if (key) grouped.set(key, { idx: actions.length - 1, installed: typeof d.package_version === 'string' ? d.package_version : null, fixes: [d.fix_versions], count: 1 })
  }
  for (const [key, g] of grouped) {
    const pkg = key.split('|').slice(1).join('|')
    const t = fixTarget(g.installed, g.fixes)
    actions[g.idx]!.action = actionText(T, 'cve_detected', {}, { pkg: `${pkg}${g.installed ? ` ${g.installed}` : ''}`, to: t.to, count: g.count })
  }

  // ── the verdict ──
  const r0 = risk[0] ?? { critical: 0, high: 0, medium: 0, low: 0, kev: 0, threat_intel: 0, exploited_or_intel: 0, exposed_assets: 0, affected_assets: 0, unassigned_critical: 0 }
  const cov = {
    ...(coverage[0] ?? { total: 0, cve_checked: 0, with_agent: 0 }),
    // kept under their old names for the PDF's tiles: Not seen for 30 days and No owner (both My Assets)
    not_seen_recently: findings.counts.not_seen, no_owner: findings.counts.no_owner,
    findings: findings.counts, confirmed: findings.confirmed, register_connected: findings.register_connected,
  }
  const level: 'critical' | 'elevated' | 'stable' =
    r0.kev > 0 || r0.threat_intel > 0 || r0.exposed_assets > 0 ? 'critical'
      : r0.critical > 0 || r0.high > 0 ? 'elevated' : 'stable'
  const parts: string[] = []
  if (r0.kev) parts.push(T.headline.kev(r0.kev))
  if (r0.threat_intel) parts.push(T.headline.intel(r0.threat_intel))
  if (r0.exposed_assets) parts.push(T.headline.exposed(r0.exposed_assets))
  const headline = level === 'critical'
    ? T.headline.critical(parts, r0.critical, r0.high, r0.affected_assets)
    : level === 'elevated' ? T.headline.elevated(r0.critical, r0.high, r0.affected_assets) : T.headline.stable
  const blindSpot = cov.total > 0 && cov.cve_checked < cov.total ? T.blindSpot(cov.total - cov.cve_checked, cov.total) : null

  const statusCount = Object.fromEntries(advStatus.map(s => [s.status, s.n])) as Record<string, number>
  return {
    period_days: days,
    verdict: { level, headline, blind_spot: blindSpot },
    risk: r0,
    actions,
    hotspots: hotspots.map(h => ({
      asset: label(h), ip: h.hostname ? h.ipAddress : null, device_type: h.deviceType, owner: h.owner?.trim() || null,
      internet_facing: !!h.isInternetFacing, criticality: h.criticalityScore, critical: h.critical, high: h.high,
      total: h.total, kev: h.kev, cve_checked: !!h.cveChecked,
    })),
    changes: period[0] ?? { opened: 0, closed: 0, new_devices: 0, new_ports: 0, new_critical: 0 },
    progress: {
      open: statusCount.open ?? 0, acknowledged: statusCount.acknowledged ?? 0, in_progress: statusCount.in_progress ?? 0,
      resolved_in_period: advResolved[0]?.n ?? 0,
      sla_total: slaTotal[0]?.n ?? 0,
      // open alerts past their fix-time target (was: advisories older than 72 hours)
      sla_breaches: slaList.map(s => ({
        summary: `${actionText(T, s.type, (s.details ?? {}) as Record<string, unknown>)} (${label(s)})`,
        age_days: Math.max(1, Math.floor((now.getTime() - new Date(s.dueAt).getTime()) / 86400_000)), assigned: !!s.assignedTo,
      })),
      unassigned_critical: r0.unassigned_critical,
    },
    coverage: cov,
  }
}

