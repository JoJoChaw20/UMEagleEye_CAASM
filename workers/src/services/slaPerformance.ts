/**
 * SLA performance (the Alerts › SLA performance page, docs/plans/2026-12-21-iso27001-compliance-sla.md): per priority
 * P1-P4, how the organisation keeps its response SLA (time until a person first acts) and resolution SLA (time to fix),
 * from the same SQL as the Alerts queue (lib/priority.ts), so the counts match its badges.
 *
 * Rules (also on the SLA policy page):
 * - The clock starts when the alert is first seen, or again when it reopens.
 * - Resolution: alerts resolved in the period, within SLA when resolved by the due date. False positives and accepted
 *   risk are decisions, not fixes, and are left out.
 * - Response: alerts whose clock started in the period and that a person acknowledged (within SLA when by the response
 *   due date), plus those still open with no response past it (breached). An alert closed automatically before
 *   anyone responded is left out: nobody was asked to respond to it in time.
 * - MTTR / MTTA: medians, in hours, of the same alerts.
 * Eight statements (counts 4, medians 4) whatever the tenant's size; each list is paged by slaAlertList.
 */
import { and, eq, gte, sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, ascPg, isoShift } from '../db/d1Sql'
import { assets, events, users } from '../db/schema.d1'
import { isOpenEvent } from '../lib/eventStatus'
import {
  ackDueAtExpr, ackStatusExpr, acknowledgedExpr, clockStartExpr, dueAtExpr, dueStatusExpr, tierExpr,
} from '../lib/priority'
import { percentileAt } from './fixTime'

export const SLA_PERIODS = [30, 90] as const
export type SlaPeriod = typeof SLA_PERIODS[number]
const TIERS = [1, 2, 3, 4] as const
const WEEKS = 12

const pct = (part: number, whole: number) => (whole ? Math.round((part / whole) * 100) : null)
const round1 = (n: number | null) => (n == null ? null : Math.round(n * 10) / 10)
const hoursBetween = (from: SQL, to: SQL) => sql<number>`(unixepoch(${to}, 'subsec') - unixepoch(${from}, 'subsec')) / 3600.0`

export interface PriorityRow {
  priority: 'P1' | 'P2' | 'P3' | 'P4'
  tier: number
  open: number
  at_risk: number
  breached: number
  awaiting_response: number
  response_breached: number
  resolved: number
  resolved_within: number
  resolution_pct: number | null
  responded: number
  responded_within: number
  response_pct: number | null
  mttr_hours: number | null
  mtta_hours: number | null
}

export interface SlaAlert {
  event_id: string; event_type: string; severity: string; priority: string
  hostname: string | null; ip: string | null; assignee: string | null
  due_at: string | null; ack_due_at: string | null; ack_status: string | null
}

export interface SlaPerformance {
  days: SlaPeriod
  totals: Omit<PriorityRow, 'priority' | 'tier'>
  by_priority: PriorityRow[]
  /** resolution SLA compliance per week, oldest first (week_start: Monday-less, the 7 days ending week_end) */
  weekly: { week_end: string; resolved: number; within: number; pct: number | null }[]
}

/** The open alerts behind the page's three lists (slaAlertList), each in the order a SOC works it: the oldest due first. */
export const SLA_LISTS = ['breached', 'no_response', 'at_risk'] as const
export type SlaList = typeof SLA_LISTS[number]
export const SLA_LIST_PAGE_MAX = 100

/** Medians per tier of `hours` over the rows `where` selects: the two middle ranks read in SQL (D1 has no percentile_cont). */
async function mediansByTier(db: DB, scope: SQL | undefined, where: SQL, hours: SQL<number>): Promise<Map<number, number>> {
  const ranked = db.select({
      tier: sql<number>`${tierExpr}`.as('tier'),
      hours: sql<number>`${hours}`.as('hours'),
      rank: sql<number>`row_number() over (partition by ${tierExpr} order by ${hours})`.as('rank'),
      n: sql<number>`count(*) over (partition by ${tierExpr})`.as('n'),
    })
    .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(scope, where))
    .as('ranked')
  const rows = await db.select({ tier: ranked.tier, hours: ranked.hours, rank: ranked.rank, n: ranked.n }).from(ranked)
    .where(sql`${ranked.rank} - 1 IN ((${ranked.n} - 1) / 2, ${ranked.n} / 2)`)
  const byTier = new Map<number, { n: number; at: Map<number, number> }>()
  for (const r of rows) {
    const g = byTier.get(Number(r.tier)) ?? { n: Number(r.n), at: new Map<number, number>() }
    g.at.set(Number(r.rank) - 1, Number(r.hours))
    byTier.set(Number(r.tier), g)
  }
  return new Map([...byTier].map(([t, g]) => [t, percentileAt(g.n, 0.5, (i) => g.at.get(i)!)!]))
}

/** Medians across all tiers together (the totals row). */
async function medianAll(db: DB, scope: SQL | undefined, where: SQL, hours: SQL<number>): Promise<number | null> {
  const ranked = db.select({
      hours: sql<number>`${hours}`.as('hours'),
      rank: sql<number>`row_number() over (order by ${hours})`.as('rank'),
      n: sql<number>`count(*) over ()`.as('n'),
    })
    .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(scope, where))
    .as('ranked_all')
  const rows = await db.select({ hours: ranked.hours, rank: ranked.rank, n: ranked.n }).from(ranked)
    .where(sql`${ranked.rank} - 1 IN ((${ranked.n} - 1) / 2, ${ranked.n} / 2)`)
  if (!rows.length) return null
  const at = new Map(rows.map((r) => [Number(r.rank) - 1, Number(r.hours)]))
  return percentileAt(Number(rows[0]!.n), 0.5, (i) => at.get(i)!)
}

/** Only the page's typical time to fix for [start, end), per priority and in all (2 statements): what the reports need
 *  (services/reportPeriodFacts.ts), with the same alerts and hours as slaPerformanceBetween's mttr_hours. */
export async function resolveMedians(db: DB, tenantId: string | undefined, start: string, end: string): Promise<{ by_tier: Map<number, number | null>; all: number | null }> {
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const where = and(eq(events.status, 'resolved'), gte(events.resolvedAt, new Date(start)), sql`${events.resolvedAt} < ${end}`, sql`${events.resolvedAt} >= ${clockStartExpr}`)!
  const hours = hoursBetween(clockStartExpr, sql`${events.resolvedAt}`)
  const [byTier, all] = await Promise.all([mediansByTier(db, scope, where, hours), medianAll(db, scope, where, hours)])
  return { by_tier: new Map([...byTier].map(([t, h]) => [t, round1(h)])), all: round1(all) }
}

/** The SLA performance page: the last 30 or 90 days. */
export async function slaPerformance(db: DB, tenantId: string | undefined, days: SlaPeriod): Promise<SlaPerformance> {
  return { days, ...(await slaPerformanceBetween(db, tenantId, new Date(Date.now() - days * 86_400_000).toISOString())) }
}

/** The same figures for any window [start, end): the reports' closed week or month (services/reportPeriodFacts.ts).
 *  No end: up to now, as the page. The open counts are as of now whatever the window. */
export async function slaPerformanceBetween(db: DB, tenantId: string | undefined, start: string, end?: string): Promise<Omit<SlaPerformance, 'days'>> {
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const since = new Date(start)
  const sinceIso = since.toISOString()
  const before = end ? sql`${events.resolvedAt} < ${end}` : undefined
  const clockBefore = end ? sql`${clockStartExpr} < ${end}` : undefined

  // resolved by a fix in the period (not a decision), with the clock before the resolution
  const resolvedInPeriod = and(eq(events.status, 'resolved'), gte(events.resolvedAt, since), before, sql`${events.resolvedAt} >= ${clockStartExpr}`)!
  // a person responded in the period's clocks
  const respondedInPeriod = and(sql`${clockStartExpr} >= ${sinceIso}`, clockBefore, acknowledgedExpr)!
  const resolveHours = hoursBetween(clockStartExpr, sql`${events.resolvedAt}`)
  const ackHours = hoursBetween(clockStartExpr, sql`${events.acknowledgedAt}`)

  const [openRows, resolvedRows, responseRows, weekRows, mttr, mtta, mttrAll, mttaAll] = await Promise.all([
    db.select({
        tier: sql<number>`${tierExpr}`,
        open: sql<number>`count(*)`,
        atRisk: sql<number>`count(*) filter (where ${dueStatusExpr} = 'due_soon')`,
        breached: sql<number>`count(*) filter (where ${dueStatusExpr} = 'overdue')`,
        awaiting: sql<number>`count(*) filter (where NOT ${acknowledgedExpr})`,
        ackBreached: sql<number>`count(*) filter (where ${ackStatusExpr} = 'overdue')`,
      })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scope, isOpenEvent())).groupBy(sql`1`),
    db.select({
        tier: sql<number>`${tierExpr}`,
        resolved: sql<number>`count(*)`,
        within: sql<number>`count(*) filter (where ${events.resolvedAt} <= ${dueAtExpr})`,
      })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scope, resolvedInPeriod)).groupBy(sql`1`),
    // responded in the period, and open with no response past the target (both count against the response SLA)
    db.select({
        tier: sql<number>`${tierExpr}`,
        responded: sql<number>`count(*) filter (where ${acknowledgedExpr})`,
        within: sql<number>`count(*) filter (where ${acknowledgedExpr} AND ${events.acknowledgedAt} <= ${ackDueAtExpr})`,
        late: sql<number>`count(*) filter (where NOT ${acknowledgedExpr} AND ${events.status} IN ('open', 'in_progress') AND ${NOW_ISO} > ${ackDueAtExpr})`,
      })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scope, sql`${clockStartExpr} >= ${sinceIso}`, clockBefore)).groupBy(sql`1`),
    // resolution SLA per week, the last 12 weeks, week 0 = the 7 days ending now
    db.select({
        week: sql<number>`CAST((julianday('now') - julianday(${events.resolvedAt})) / 7 AS INTEGER)`,
        resolved: sql<number>`count(*)`,
        within: sql<number>`count(*) filter (where ${events.resolvedAt} <= ${dueAtExpr})`,
      })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scope, eq(events.status, 'resolved'), sql`${events.resolvedAt} >= ${isoShift(`-${WEEKS * 7} days`)}`,
        sql`${events.resolvedAt} >= ${clockStartExpr}`))
      .groupBy(sql`1`),
    mediansByTier(db, scope, resolvedInPeriod, resolveHours),
    mediansByTier(db, scope, respondedInPeriod, ackHours),
    medianAll(db, scope, resolvedInPeriod, resolveHours),
    medianAll(db, scope, respondedInPeriod, ackHours),
  ])

  const by_priority: PriorityRow[] = TIERS.map((t) => {
    const o = openRows.find((r) => Number(r.tier) === t)
    const r = resolvedRows.find((x) => Number(x.tier) === t)
    const a = responseRows.find((x) => Number(x.tier) === t)
    const resolved = Number(r?.resolved ?? 0), resolvedWithin = Number(r?.within ?? 0)
    const responded = Number(a?.responded ?? 0), respondedWithin = Number(a?.within ?? 0), late = Number(a?.late ?? 0)
    return {
      priority: `P${t}` as PriorityRow['priority'], tier: t,
      open: Number(o?.open ?? 0), at_risk: Number(o?.atRisk ?? 0), breached: Number(o?.breached ?? 0),
      awaiting_response: Number(o?.awaiting ?? 0), response_breached: Number(o?.ackBreached ?? 0),
      resolved, resolved_within: resolvedWithin, resolution_pct: pct(resolvedWithin, resolved),
      responded: responded + late, responded_within: respondedWithin, response_pct: pct(respondedWithin, responded + late),
      mttr_hours: round1(mttr.get(t) ?? null), mtta_hours: round1(mtta.get(t) ?? null),
    }
  })
  const sum = (k: keyof PriorityRow) => by_priority.reduce((s, r) => s + Number(r[k] ?? 0), 0)
  const totals = {
    open: sum('open'), at_risk: sum('at_risk'), breached: sum('breached'),
    awaiting_response: sum('awaiting_response'), response_breached: sum('response_breached'),
    resolved: sum('resolved'), resolved_within: sum('resolved_within'), resolution_pct: pct(sum('resolved_within'), sum('resolved')),
    responded: sum('responded'), responded_within: sum('responded_within'), response_pct: pct(sum('responded_within'), sum('responded')),
    mttr_hours: round1(mttrAll), mtta_hours: round1(mttaAll),
  }

  const now = Date.now()
  const weekly = Array.from({ length: WEEKS }, (_, i) => WEEKS - 1 - i).map((w) => {
    const r = weekRows.find((x) => Number(x.week) === w)
    const resolved = Number(r?.resolved ?? 0), within = Number(r?.within ?? 0)
    return { week_end: new Date(now - w * 7 * 86_400_000).toISOString().slice(0, 10), resolved, within, pct: pct(within, resolved) }
  })

  return { totals, by_priority, weekly }
}

/** One page of a list (SLA_LISTS) with its total: resolution SLA breached, no response in time, or resolution
 *  SLA at risk (the last quarter of its window, as the page's at-risk count). Two statements. */
export async function slaAlertList(db: DB, tenantId: string | undefined, kind: SlaList, page: number, pageSize: number) {
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const { where, order } = {
    breached: { where: sql`${dueStatusExpr} = 'overdue'`, order: ascPg(dueAtExpr) },
    no_response: { where: sql`${ackStatusExpr} = 'overdue'`, order: ascPg(ackDueAtExpr) },
    // the same as the at-risk count: in the last quarter of its resolution window
    at_risk: { where: sql`${dueStatusExpr} = 'due_soon'`, order: ascPg(dueAtExpr) },
  }[kind]
  const cond = and(scope, isOpenEvent(), where)
  const [rows, [count]] = await Promise.all([
    db.select({
        eventId: events.eventId, eventType: events.eventType, severity: events.severity, tier: tierExpr,
        hostname: assets.hostname, ip: assets.ipAddress, assignee: users.username,
        dueAt: dueAtExpr, ackDueAt: ackDueAtExpr, ackStatus: ackStatusExpr,
      })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).leftJoin(users, eq(events.assignedTo, users.userId))
      .where(cond).orderBy(order, ascPg(events.eventId)).limit(pageSize).offset((page - 1) * pageSize),
    db.select({ n: sql<number>`count(*)` }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(cond),
  ])
  const items: SlaAlert[] = rows.map((r) => ({
    event_id: r.eventId, event_type: r.eventType, severity: r.severity, priority: `P${Number(r.tier)}`,
    hostname: r.hostname ?? null, ip: r.ip ?? null, assignee: r.assignee ?? null,
    due_at: r.dueAt ? new Date(r.dueAt).toISOString() : null,
    ack_due_at: r.ackDueAt ? new Date(r.ackDueAt).toISOString() : null, ack_status: r.ackStatus ?? null,
  }))
  return { kind, total: Number(count?.n ?? 0), page, page_size: pageSize, items }
}
