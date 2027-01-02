/**
 * overview.ts - the overall status a person sees on the dashboard, for "how are we doing / what is going on /
 * what should we fix first" questions in the chat. Every number comes from the database with the dashboard's
 * own rules: postureScore (lib/eventStatus), agentLiveness, and the priority score (lib/priority) with the
 * dashboard's tiers (P0 direct threat intel, P1 >= 100, P2 >= 75, P3 the rest).
 *
 * Access is decided by the caller (intelRunner-style, from the signed-in user): `detail` false gives counts
 * only, with no device names (a role limited to status and score, and the Platform Superadmin).
 */
import { and, eq, gte, isNull, sql } from 'drizzle-orm'
import { inService } from '../lib/assetLifecycle'
import type { getDb } from '../db/client'
import { NOW_ISO, descPg, isoShift } from '../db/d1Sql'
import { advisories, agents, assets, events, scanResults } from '../db/schema.d1'
import { agentLiveness } from '../lib/agentLiveness'
import { ACTIVE_ADVISORY_STATUSES } from '../lib/advisoryScope'
import { isOpenEvent } from '../lib/eventStatus'
import { dueAtExpr, priorityExpr, tierExpr } from '../lib/priority'
import { kbLabel } from '../lib/alertSignals'
import { TIER_LABEL, priorityReasons, tierOfPriority, type Severity } from '../lib/alertRank'
import { actNowExpr, combinePosture, overdueExpr, reviewedDevice, riskExpr, scoredAlert, seenSince } from '../services/postureScore'

type DB = ReturnType<typeof getDb>

/** Database reads one overview makes; counted in the chat budget before it runs. */
export const OVERVIEW_SUBREQUESTS = 6
export const TOP_PRIORITIES = 8
const DAY = 86_400_000

export interface OverviewScope { tenantId?: string; detail: boolean }

export interface PriorityItem {
  tier: string; priority_score: number; due: string | null; severity: string; alert_type: string; status: string
  device?: string; internet_facing?: boolean; what?: string; advisory?: string | null; first_seen: string | null
  /** the rules that set its priority (lib/alertRank.ts priorityReasons) */
  why: string[]
}

/** PURE. The tier name of an alert's priority number (lib/alertRank.ts): Compromise, Exploited, Fix, Review. */
export function tierOf(priority: number): string {
  return TIER_LABEL[tierOfPriority(priority)]
}

const short = (v: unknown, max = 80): string => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max)

/** PURE. A one-line description of what an alert is about, from its details. */
export function alertWhat(alertType: string, d: Record<string, unknown>): string {
  if (alertType === 'cve_detected' && d.package_name) {
    const cves = Number(d.cve_count ?? 0), kev = Number(d.kev_count ?? 0)
    return short(`${d.package_name} ${d.package_version ?? ''}: ${cves || 1} CVE(s)${kev ? `, ${kev} known exploited` : ''}${d.fix_to ? `, fixed in ${d.fix_to}` : ''}`, 140)
  }
  if (d.cve_id) return short(`${d.cve_id}${d.kev ? ' (known exploited)' : ''}`)
  if (d.port) return short(`port ${d.port}/${d.protocol ?? 'tcp'}${d.service ? ` (${d.service})` : ''} open`)
  if (d.indicator_value) return short(`threat-intel match: ${d.indicator_value}${d.matched_on ? ` (${d.matched_on})` : ''}`)
  if (alertType === 'os_patch_missing' && d.platform === 'linux') return short(`${d.updates ?? '?'} Linux security update(s) waiting`)
  if (alertType === 'os_patch_missing') return short(`missing Windows update${kbLabel(d.kb) ? ` ${kbLabel(d.kb)}` : 's'}`)
  if (alertType === 'security_baseline') return short(`security baseline ${d.percent ?? '?'}% (target ${d.target ?? '?'}%), ${d.failed ?? '?'} checks failed`)
  if (alertType === 'retired_active' && d.source === 'inventory') return short(`marked ${String(d.status_label ?? d.status ?? 'retired').toLowerCase()} in the Inventory, yet it is still on the network`)
  if (alertType === 'retired_active') return short(`${d.tool ?? 'a connected tool'} lists it as ${d.status_label ?? d.status ?? 'retired'}, yet it is still on the network`)
  return short(alertType.replace(/_/g, ' '))
}

export async function loadOverview(db: DB, scope: OverviewScope, now = Date.now()) {
  const assetScope = scope.tenantId ? eq(assets.tenantId, scope.tenantId) : undefined
  const open = isOpenEvent()

  const [assetRow, agentRows, scanRow, alertRow, advisoryRows, top] = await Promise.all([
    db.select({
      total: sql<number>`count(*)`,
      critical: sql<number>`count(*) filter (where ${assets.criticalityScore} >= 8)`,
      internet: sql<number>`count(*) filter (where COALESCE(${assets.internetFacingOverride}, ${assets.isInternetFacing}))`,
      // the posture score's inputs (services/postureScore.ts), read here so the overview stays within its reads
      assessed: sql<number>`count(*) filter (where ${seenSince(isoShift('-30 days'))})`,
      seen7d: sql<number>`count(*) filter (where ${seenSince(isoShift('-7 days'))})`,
      typed: sql<number>`count(*) filter (where ${assets.deviceType} <> 'unknown')`,
      reviewed: sql<number>`count(*) filter (where ${reviewedDevice})`,
    }).from(assets).where(and(assetScope, inService())),   // retired, lost and disposed assets do not count
    db.select({ kind: agents.kind, lastHeartbeat: agents.lastHeartbeat }).from(agents)
      .where(and(scope.tenantId ? eq(agents.tenantId, scope.tenantId) : undefined, isNull(agents.retiredAt))),
    db.select({
      total: sql<number>`count(*)`,
      failed: sql<number>`count(*) filter (where ${scanResults.status} = 'failed')`,
      running: sql<number>`count(*) filter (where ${scanResults.status} in ('pending', 'running', 'queued'))`,
      last: sql<string | null>`max(${scanResults.completedAt})`,
    }).from(scanResults).where(and(scope.tenantId ? eq(scanResults.tenantId, scope.tenantId) : undefined, gte(scanResults.startedAt, new Date(now - 7 * DAY)))),
    db.select({
      total: sql<number>`count(*)`,
      critical: sql<number>`count(*) filter (where ${events.severity} = 'critical')`,
      high: sql<number>`count(*) filter (where ${events.severity} = 'high')`,
      medium: sql<number>`count(*) filter (where ${events.severity} = 'medium')`,
      low: sql<number>`count(*) filter (where ${events.severity} = 'low')`,
      newWeek: sql<number>`count(*) filter (where ${events.firstSeen} >= ${new Date(now - 7 * DAY).toISOString()})`,
      p0: sql<number>`count(*) filter (where ${tierExpr} = 1)`,
      p1: sql<number>`count(*) filter (where ${tierExpr} = 2)`,
      p2: sql<number>`count(*) filter (where ${tierExpr} = 3)`,
      overdue: sql<number>`count(*) filter (where ${NOW_ISO} > ${dueAtExpr})`,
      risk: sql<number>`COALESCE(sum(${riskExpr}) filter (where ${inService()} AND ${scoredAlert}), 0)`,
      riskOverdue: sql<number>`COALESCE(sum(${riskExpr}) filter (where ${inService()} AND ${scoredAlert} AND ${overdueExpr}), 0)`,
      actNow: sql<number>`count(*) filter (where ${inService()} AND ${scoredAlert} AND ${actNowExpr})`,
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(and(assetScope, open)),
    db.select({ status: advisories.status, n: sql<number>`count(*)` }).from(advisories)
      .innerJoin(events, eq(advisories.eventId, events.eventId)).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(assetScope).groupBy(advisories.status),
    scope.detail
      ? db.select({
          eventId: events.eventId, type: events.eventType, severity: events.severity, status: events.status, details: events.details,
          firstSeen: events.firstSeen, score: priorityExpr, dueAt: dueAtExpr, hostname: assets.hostname, ip: assets.ipAddress,
          internet: sql<boolean>`COALESCE(${assets.internetFacingOverride}, ${assets.isInternetFacing})`,
          // the priority inputs, as priorityExpr reads them (is_internet_facing, not the override), for why
          rankInternet: assets.isInternetFacing, criticality: assets.criticalityScore, composite: events.compositeRiskScore,
          advisory: sql<string | null>`(SELECT a.advisory_id FROM advisories a WHERE a.event_id = ${events.eventId}
            AND a.status IN (${sql.join(ACTIVE_ADVISORY_STATUSES.map(s => sql`${s}`), sql`, `)}) ORDER BY a.created_at DESC LIMIT 1)`,
        }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
          .where(and(assetScope, open)).orderBy(descPg(priorityExpr), descPg(events.firstSeen)).limit(TOP_PRIORITIES)
      : Promise.resolve([]),
  ])
  return buildOverview({ assets: assetRow[0], agents: agentRows, scans: scanRow[0], alerts: alertRow[0], advisories: advisoryRows, top }, scope, now)
}

type Counts = Record<string, number | string | null | undefined>
export interface OverviewRows {
  assets?: Counts; agents: Array<{ kind: string | null; lastHeartbeat: Date | string | null }>; scans?: Counts; alerts?: Counts
  advisories: Array<{ status: string; n: number }>
  top: Array<{ eventId: string; type: string; severity: string; status: string; details: unknown; firstSeen: Date | string | null; score: number; dueAt?: Date | string | null; hostname: string | null; ip: string | null; internet: boolean; advisory: string | null
    rankInternet?: boolean | null; criticality?: number | null; composite?: string | number | null }>
}

const num = (v: unknown) => Number(v ?? 0) || 0
const iso = (v: unknown) => (v == null ? null : v instanceof Date ? v.toISOString() : String(v))

/** PURE. The overview from its rows: sections the dashboard shows, and the priorities to act on first. */
export function buildOverview(rows: OverviewRows, scope: OverviewScope, now = Date.now()) {
  const totalAssets = num(rows.assets?.total), criticalAssets = num(rows.assets?.critical)
  const openCritical = num(rows.alerts?.critical), openHigh = num(rows.alerts?.high)
  const live = { online: 0, degraded: 0, offline: 0 }
  for (const a of rows.agents) live[agentLiveness(a.lastHeartbeat, a.kind, now)]++
  const byStatus = Object.fromEntries(rows.advisories.map(r => [r.status, num(r.n)]))
  const activeAdvisories = ACTIVE_ADVISORY_STATUSES.reduce((n, s) => n + num(byStatus[s]), 0)
  const p0 = num(rows.alerts?.p0), p1 = num(rows.alerts?.p1), p2 = num(rows.alerts?.p2)
  const openTotal = num(rows.alerts?.total)
  return {
    scope: scope.tenantId ? 'this company' : 'all companies',
    // Stated as a value: verification reads numbers in values, not inside field names like scans_last_7_days.
    period_days: 7,
    // version 2, the dashboard's score (services/postureScore.ts)
    posture_score: combinePosture({
      risk: num(rows.alerts?.risk), riskOverdue: num(rows.alerts?.riskOverdue), actNow: num(rows.alerts?.actNow),
      inService: totalAssets, assessed: num(rows.assets?.assessed), seen7d: num(rows.assets?.seen7d), typed: num(rows.assets?.typed), reviewed: num(rows.assets?.reviewed),
      agentsDeployed: rows.agents.length, agentsOnline: live.online,
    }).score,
    assets: { total: totalAssets, critical: criticalAssets, internet_facing: num(rows.assets?.internet) },
    agents: { total: rows.agents.length, ...live },
    scans_last_7_days: { total: num(rows.scans?.total), failed: num(rows.scans?.failed), in_progress: num(rows.scans?.running), last_completed: iso(rows.scans?.last) },
    open_alerts: { total: openTotal, critical: openCritical, high: openHigh, medium: num(rows.alerts?.medium), low: num(rows.alerts?.low), new_last_7_days: num(rows.alerts?.newWeek) },
    advisories: { active: activeAdvisories, by_status: byStatus },
    priority_tiers: { compromise: p0, exploited: p1, fix: p2, review: Math.max(0, openTotal - p0 - p1 - p2) },
    overdue_alerts: num(rows.alerts?.overdue),
    ...(scope.detail ? {
      top_priorities: rows.top.map((t): PriorityItem => {
        const d = (t.details ?? {}) as Record<string, unknown>
        return {
          tier: tierOf(num(t.score)), priority_score: Math.round((num(t.score) % 1000) * 10) / 10, due: iso(t.dueAt),
          severity: t.severity, alert_type: t.type, status: t.status,
          device: short(t.hostname || t.ip, 80), internet_facing: Boolean(t.internet), what: alertWhat(t.type, d),
          advisory: t.advisory ? t.advisory.slice(0, 8) : null, first_seen: iso(t.firstSeen),
          why: priorityReasons({
            type: t.type, severity: t.severity as Severity, details: d,
            compositeRiskScore: t.composite == null || t.composite === '' ? null : Number(t.composite),
            internetFacing: Boolean(t.rankInternet), criticality: t.criticality ?? 5,
          }),
        }
      }),
    } : { note: 'Counts only for this role: device names and individual alerts are not shown.' }),
    tiers_explained: 'Tiers are shown to people as priorities P1-P4. P1 compromise = threat intelligence seen on a device (investigate within 24 hours); P2 exploited = a CVE on CISA KEV (fix within 7 days if internet-facing, otherwise 14); P3 fix = other vulnerabilities and exposures (15/30/90/180 days by severity); P4 review = changes and new devices to confirm (7 days). These are the default resolution SLA targets; the response SLA (a person first acts) is by default P1 1 hour, P2 4 hours, P3 24 hours, P4 72 hours. priority_score is 0-100 within the tier; due is the resolution SLA due date. why lists the rules that set each item\'s priority.',
  }
}
