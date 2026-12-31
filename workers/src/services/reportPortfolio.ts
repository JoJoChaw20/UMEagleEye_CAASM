/**
 * services/reportPortfolio.ts: the platform superadmin's portfolio summary (the "All tenants" report): one row per
 * active organisation, worst first, for the chosen report type's period (lib/reportPeriod.ts). Each figure is the
 * one that organisation's own report shows (services/reportState.ts, services/reportPeriodFacts.ts, the posture card),
 * so a row can be checked against it. Organisations are never merged, and no device name, username or email appears:
 * the details stay in each organisation's own reports.
 *
 * A few statements grouped by organisation, whatever their number; only the score at the period's start is read
 * organisation by organisation (the posture history), one after another so D1 is not asked for them all at once.
 */
import { and, eq, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO } from '../db/d1Sql'
import { assets, events, tenants } from '../db/schema.d1'
import { inService, lastSeenExpr } from '../lib/assetLifecycle'
import { cleanSlaPolicy } from '../lib/alertRank'
import { isOpenEvent, unownedCondition } from '../lib/eventStatus'
import { dueAtExpr, tierExpr } from '../lib/priority'
import type { ReportPeriod, ReportType } from '../lib/reportPeriod'
import { pct, verdictLevel, type Level } from '../lib/reportRules'
import { dailyScores, scoreAt } from './postureAt'
import { emptyPosture, postureByTenant } from './postureScore'
import { feedHealth, type FeedState } from './reportDomains'
import { listReportMetas } from './reportStore'

export interface PortfolioRow {
  organisation: string
  level: Level
  posture: number
  /** the score at the period's start (null: no history yet) */
  posture_then: number | null
  critical_threats: number
  most_urgent: number
  fixes_past_sla: number
  fixes_past_sla_unassigned: number
  /** fixes (P1 to P3) whose deadline fell in the period, met by it; and the period before */
  sla_attainment_pct: number | null
  sla_attainment_then: number | null
  on_time_pct: number | null
  opened: number
  closed: number
  /** the posture's coverage part (null: not measured) */
  estate_watched: number | null
  devices: number
  /** the newest sighting of any of its devices: data still arriving */
  last_data: string | null
  /** its last completed report of this type */
  last_report: string | null
}

export interface Portfolio {
  tenants: PortfolioRow[]
  totals: { organisations: number; critical: number; elevated: number; stable: number; critical_threats: number; fixes_past_sla: number; devices: number; posture_median: number | null }
  feeds: FeedState[]
  /** the organisations keep different fix deadlines: their shares are each against their own */
  sla_differs: boolean
}

const RANK: Record<Level, number> = { critical: 0, elevated: 1, stable: 2 }
const median = (xs: number[]) => {
  if (!xs.length) return null
  const s = [...xs].sort((a, b) => a - b), m = Math.floor(s.length / 2)
  return s.length % 2 ? s[m]! : Math.round((s[m - 1]! + s[m]!) / 2)
}

/** The period's flow per organisation, with services/reportPeriodFacts.ts's rules (fixes are P1 to P3). */
function periodByTenant(db: DB, start: string, end: string) {
  const within = (col: unknown) => sql`(${col} >= ${start} AND ${col} < ${end})`
  const closedIn = within(events.resolvedAt)
  const resolved = sql`(${events.status} = 'resolved' AND ${closedIn})`
  const fix = sql`(${tierExpr} <= 3)`
  const fellDue = sql`(${within(dueAtExpr)} AND ${events.status} NOT IN ('false_positive', 'accepted_risk') AND ${fix})`
  const n = (cond: unknown) => sql<number>`count(*) filter (where ${cond})`
  return db.select({
      tenantId: assets.tenantId,
      opened: n(within(events.firstSeen)),
      resolved: n(resolved),
      closedOther: n(sql`${events.status} IN ('false_positive', 'accepted_risk') AND ${closedIn}`),
      fixesResolved: n(sql`${resolved} AND ${fix}`),
      onTime: n(sql`${resolved} AND ${fix} AND ${events.resolvedAt} <= ${dueAtExpr}`),
      fellDue: n(fellDue),
      met: n(sql`${fellDue} AND ${events.status} = 'resolved' AND ${events.resolvedAt} <= ${dueAtExpr}`),
    }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).groupBy(assets.tenantId)
}

export async function portfolioSummary(db: DB, kv: KVNamespace | null, type: ReportType, p: ReportPeriod, now = new Date()): Promise<Portfolio> {
  const late = sql`${NOW_ISO} > ${dueAtExpr}`
  const [orgs, stateRows, facts, prev, postures, seen, feeds, metas] = await Promise.all([
    db.select({ id: tenants.tenantId, name: tenants.name, sla: tenants.slaPolicy }).from(tenants).where(eq(tenants.isActive, true)),
    // the open-work figures of services/reportState.ts, per organisation
    db.select({
        tenantId: assets.tenantId,
        p1: sql<number>`count(*) filter (where ${tierExpr} = 1)`,
        p2: sql<number>`count(*) filter (where ${tierExpr} = 2)`,
        fixesLate: sql<number>`count(*) filter (where ${tierExpr} <= 3 and ${late})`,
        fixesLateUnowned: sql<number>`count(*) filter (where ${tierExpr} <= 3 and ${late} and ${unownedCondition})`,
      }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(isOpenEvent()).groupBy(assets.tenantId),
    periodByTenant(db, p.start, p.end),
    periodByTenant(db, p.prevStart, p.prevEnd),
    postureByTenant(db),
    db.select({ tenantId: assets.tenantId, at: sql<string | null>`max(${lastSeenExpr()})` }).from(assets).where(inService()).groupBy(assets.tenantId),
    feedHealth(kv),
    listReportMetas(kv),
  ])
  const by = <T extends { tenantId: string | null }>(rows: T[]) => new Map(rows.map((r) => [r.tenantId ?? '', r]))
  const state = by(stateRows), now1 = by(facts), before = by(prev), seenBy = by(seen)
  const lastReport = new Map<string, string>()
  for (const m of metas) {
    if (m.report_type !== type || m.status !== 'completed' || !m.tenant_id) continue
    if (!lastReport.has(m.tenant_id) || m.created_at > lastReport.get(m.tenant_id)!) lastReport.set(m.tenant_id, m.created_at)
  }
  // the score at the period's start, organisation by organisation
  const then = new Map<string, number | null>()
  for (const o of orgs) then.set(o.id, scoreAt(await dailyScores(db, o.id, p.start, now), p.start))

  const rows: PortfolioRow[] = orgs.map((o) => {
    const s = state.get(o.id), f = now1.get(o.id), b = before.get(o.id)
    const posture = postures.get(o.id) ?? emptyPosture()
    const num = (v: unknown) => Number(v ?? 0)
    const p1 = num(s?.p1), p2 = num(s?.p2), fixesLate = num(s?.fixesLate)
    return {
      organisation: o.name,
      level: verdictLevel({ p1, p2, mostUrgent: posture.act_now, fixesPastSla: fixesLate }),
      posture: posture.score, posture_then: then.get(o.id) ?? null,
      critical_threats: p1 + p2, most_urgent: posture.act_now,
      fixes_past_sla: fixesLate, fixes_past_sla_unassigned: num(s?.fixesLateUnowned),
      sla_attainment_pct: pct(num(f?.met), num(f?.fellDue)), sla_attainment_then: pct(num(b?.met), num(b?.fellDue)),
      on_time_pct: pct(num(f?.onTime), num(f?.fixesResolved)),
      opened: num(f?.opened), closed: num(f?.resolved) + num(f?.closedOther),
      estate_watched: posture.coverage, devices: posture.coverage_parts.typed.total,
      last_data: seenBy.get(o.id)?.at ? new Date(seenBy.get(o.id)!.at as string).toISOString() : null,
      last_report: lastReport.get(o.id) ?? null,
    }
  }).sort((a, b) => RANK[a.level] - RANK[b.level] || b.most_urgent - a.most_urgent || b.critical_threats - a.critical_threats
    || b.fixes_past_sla - a.fixes_past_sla || a.organisation.localeCompare(b.organisation))

  const count = (l: Level) => rows.filter((r) => r.level === l).length
  const sum = (k: 'critical_threats' | 'fixes_past_sla' | 'devices') => rows.reduce((n, r) => n + r[k], 0)
  const policies = new Set(orgs.map((o) => JSON.stringify(Object.entries(cleanSlaPolicy(o.sla)).sort())))
  return {
    tenants: rows,
    totals: {
      organisations: rows.length, critical: count('critical'), elevated: count('elevated'), stable: count('stable'),
      critical_threats: sum('critical_threats'), fixes_past_sla: sum('fixes_past_sla'), devices: sum('devices'),
      // organisations with devices only: one with none scores 100 with nothing to score
      posture_median: median(rows.filter((r) => r.devices > 0).map((r) => r.posture)),
    },
    feeds,
    sla_differs: policies.size > 1,
  }
}
