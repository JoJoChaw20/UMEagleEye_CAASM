/**
 * Fix-time figures for the SOC to report upward (Dashboard and Reports): the work waiting, what is
 * overdue or due in the next 7 days (in alerts and in estimated hours, lib/alertRank.ts EFFORT_HOURS),
 * how many alerts were fixed within their target, and how long fixes actually take here.
 *
 * Time to resolve is measured per alert type from the tenant's own resolved alerts (last 90 days):
 * the median, from when the fix-time clock started (first seen, or reopened) to resolved. It is shown
 * as an expectation only from MIN_RESOLVED alerts of that type: fewer would be guesswork.
 * On time: alerts resolved in the last 30 days whose resolution came before their due date (closed as
 * false positive or accepted risk is a decision, not a fix, so those are left out of both).
 */
import { and, eq, gte, sql, type SQL } from 'drizzle-orm'
import type { getDb } from '../db/client'
import { NOW_ISO, isoShift } from '../db/d1Sql'
import { assets, events } from '../db/schema.d1'
import { isOpenEvent } from '../lib/eventStatus'
import { clockStartExpr, dueAtExpr, effortHoursExpr, effortKeyExpr, tierExpr } from '../lib/priority'
import { EFFORT_HOURS, EFFORT_LABEL, type EffortKey } from '../lib/alertRank'

type DB = ReturnType<typeof getDb>

export const MIN_RESOLVED = 10
const DAY = 86_400_000

export interface Workload { count: number; hours: number }
export interface FixTime {
  open: Workload
  overdue: Workload
  /** overdue fixes: P1-P3 past their SLA, P4 reviews (changes, new devices) left out (Alerts ?overdue=true&tier_max=3) */
  overdue_fixes: Workload
  due_7d: Workload
  /** open new-device alerts (P4 reviews, inside the 'review' effort and the overdue counts): the same devices as the
   *  Dashboard's Unreviewed devices, so it shows them once and the other change reviews apart (Alerts ?exclude_type=new_device) */
  new_device_reviews: { open: number; hours: number; overdue: number; overdue_hours: number }
  by_effort: Array<{ key: EffortKey; label: string; hours_each: number; open: number; hours: number; overdue: number; due_7d: number }>
  on_time_30d: { resolved: number; on_time: number; pct: number | null }
  time_to_resolve: Array<{ type: string; resolved: number; median_hours: number; reliable: boolean }>
  min_resolved: number
}

const resolvedHours = sql<number>`(unixepoch(${events.resolvedAt}, 'subsec') - unixepoch(${clockStartExpr}, 'subsec')) / 3600.0`
const round1 = (n: unknown) => Math.round(Number(n ?? 0) * 10) / 10

/** Postgres percentile_cont for sorted values: linear interpolation between the two nearest ranks (null when there are none). */
export function percentileCont(sorted: number[], p: number): number | null {
  return percentileAt(sorted.length, p, (i) => sorted[i]!)
}

/** The same interpolation when only the two ranks it needs are at hand: n values in all, `at(i)` the i-th smallest (0-based). */
export function percentileAt(n: number, p: number, at: (i: number) => number): number | null {
  if (n === 0) return null
  const pos = p * (n - 1)
  const lo = Math.floor(pos)
  const hi = Math.ceil(pos)
  return at(lo) + (at(hi) - at(lo)) * (pos - lo)
}

/** One row per rank a median needs: the lower and upper middle of an alert type's resolve times (one row when they coincide),
 *  with the number of resolved alerts of the type. Ranked in SQL so a tenant with thousands of resolved alerts reads two rows a type. */
export async function timeToResolveRows(db: DB, scope: SQL | undefined, type?: string) {
  const ranked = db.select({
      type: events.eventType,
      hours: resolvedHours.as('hours'),
      rank: sql<number>`row_number() over (partition by ${events.eventType} order by ${resolvedHours})`.as('rank'),
      n: sql<number>`count(*) over (partition by ${events.eventType})`.as('n'),
    })
    .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(scope, eq(events.status, 'resolved'), gte(events.resolvedAt, new Date(Date.now() - 90 * DAY)),
      sql`${events.resolvedAt} >= ${clockStartExpr}`, type ? sql`${events.eventType} = ${type}` : undefined))
    .as('ranked')
  // median ranks, 0-based: (n-1)/2 and n/2 in integer division are floor and ceil of 0.5*(n-1)
  return db.select({ type: ranked.type, hours: ranked.hours, rank: ranked.rank, n: ranked.n }).from(ranked)
    .where(sql`${ranked.rank} - 1 IN ((${ranked.n} - 1) / 2, ${ranked.n} / 2)`)
}

/** Median hours to resolve per alert type, last 90 days, in `scope` (one type when given). D1 has no percentile_cont: the two middle
 *  ranks are read (timeToResolveRows) and the median is interpolated here. */
async function timeToResolve(db: DB, scope: SQL | undefined, type?: string) {
  const rows = await timeToResolveRows(db, scope, type)
  const byType = new Map<string, { n: number; at: Map<number, number> }>()
  for (const r of rows) {
    const g = byType.get(r.type) ?? { n: Number(r.n), at: new Map<number, number>() }
    g.at.set(Number(r.rank) - 1, Number(r.hours))
    byType.set(r.type, g)
  }
  return [...byType].map(([t, g]) => ({ type: t, resolved: g.n, median_hours: round1(percentileAt(g.n, 0.5, (i) => g.at.get(i)!)), reliable: g.n >= MIN_RESOLVED }))
    .sort((a, b) => b.resolved - a.resolved)
}

// a new-device alert in the review tier (P4): one device waiting for review
const ndReview = sql`${events.eventType} = 'new_device' and ${tierExpr} = 4`

export async function fixTimeSummary(db: DB, tenantId: string | undefined): Promise<FixTime> {
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const week = isoShift('+7 days')
  const [workRows, onTime, ttr] = await Promise.all([
    db.select({
        key: sql<string>`${effortKeyExpr}`,
        open: sql<number>`count(*)`,
        hours: sql<number>`sum(${effortHoursExpr})`,
        overdue: sql<number>`count(*) filter (where ${NOW_ISO} > ${dueAtExpr})`,
        overdueHours: sql<number>`COALESCE(sum(${effortHoursExpr}) filter (where ${NOW_ISO} > ${dueAtExpr}), 0)`,
        overdueFix: sql<number>`count(*) filter (where ${NOW_ISO} > ${dueAtExpr} and ${tierExpr} <= 3)`,
        overdueFixHours: sql<number>`COALESCE(sum(${effortHoursExpr}) filter (where ${NOW_ISO} > ${dueAtExpr} and ${tierExpr} <= 3), 0)`,
        due7: sql<number>`count(*) filter (where ${dueAtExpr} between ${NOW_ISO} and ${week})`,
        due7Hours: sql<number>`COALESCE(sum(${effortHoursExpr}) filter (where ${dueAtExpr} between ${NOW_ISO} and ${week}), 0)`,
        // new-device reviews: the dashboard counts these once, as Unreviewed devices
        ndOpen: sql<number>`count(*) filter (where ${ndReview})`,
        ndHours: sql<number>`COALESCE(sum(${effortHoursExpr}) filter (where ${ndReview}), 0)`,
        ndOverdue: sql<number>`count(*) filter (where ${ndReview} and ${NOW_ISO} > ${dueAtExpr})`,
        ndOverdueHours: sql<number>`COALESCE(sum(${effortHoursExpr}) filter (where ${ndReview} and ${NOW_ISO} > ${dueAtExpr}), 0)`,
      })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scope, isOpenEvent()))
      .groupBy(sql`1`),
    db.select({
        resolved: sql<number>`count(*)`,
        onTime: sql<number>`count(*) filter (where ${events.resolvedAt} <= ${dueAtExpr})`,
      })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scope, eq(events.status, 'resolved'), gte(events.resolvedAt, new Date(Date.now() - 30 * DAY)))),
    timeToResolve(db, scope),
  ])

  const by_effort = (Object.keys(EFFORT_HOURS) as EffortKey[]).map((key) => {
    const r = workRows.find((w) => w.key === key)
    return {
      key, label: EFFORT_LABEL[key], hours_each: EFFORT_HOURS[key],
      open: r?.open ?? 0, hours: round1(r?.hours), overdue: r?.overdue ?? 0, due_7d: r?.due7 ?? 0,
    }
  }).filter((r) => r.open > 0)
  const sum = (f: (w: typeof workRows[number]) => number) => round1(workRows.reduce((s, w) => s + Number(f(w) ?? 0), 0))
  const resolved = onTime[0]?.resolved ?? 0
  const inTime = onTime[0]?.onTime ?? 0
  return {
    open: { count: sum((w) => w.open), hours: sum((w) => w.hours) },
    overdue: { count: sum((w) => w.overdue), hours: sum((w) => w.overdueHours) },
    overdue_fixes: { count: sum((w) => w.overdueFix), hours: sum((w) => w.overdueFixHours) },
    due_7d: { count: sum((w) => w.due7), hours: sum((w) => w.due7Hours) },
    new_device_reviews: {
      open: sum((w) => w.ndOpen), hours: sum((w) => w.ndHours),
      overdue: sum((w) => w.ndOverdue), overdue_hours: sum((w) => w.ndOverdueHours),
    },
    by_effort,
    on_time_30d: { resolved, on_time: inTime, pct: resolved ? Math.round((inTime / resolved) * 100) : null },
    time_to_resolve: ttr,
    min_resolved: MIN_RESOLVED,
  }
}

/** One alert's expectation: the tenant's median for its type, when there are enough to go by. */
export async function expectedTimeToResolve(db: DB, tenantId: string | null, type: string): Promise<{ median_hours: number; resolved: number } | null> {
  if (!tenantId) return null
  const [r] = await timeToResolve(db, eq(assets.tenantId, tenantId), type)
  return r && r.reliable ? { median_hours: r.median_hours, resolved: r.resolved } : null
}
