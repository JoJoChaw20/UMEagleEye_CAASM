/**
 * Weekly history (lib/weekly.ts): one record per tenant per finished week, kept in weekly_snapshots.
 *
 * The nightly job (cron/triggers.ts) records each tenant's weeks that are missing, the last
 * MAX_BACKFILL at most: on Monday the week that just ended, the first time the weeks before it
 * (reconstructed from alert dates, `backfilled`). One SQL statement per tenant computes all its
 * missing weeks, and one batch saves them: a few subrequests a night whatever the number of weeks.
 *
 * "Open when the week ended": first seen before the end, and still open, or closed after it (an
 * alert closed without a resolved date counts as closed when last updated). A reconstructed week
 * counts each alert with its severity, tier and due date of today, and cannot know devices removed
 * since; a week recorded when it ends has the numbers of that moment.
 */
import { eq, gte, sql } from 'drizzle-orm'
import type { getDb } from '../db/client'
import { rows, descPg } from '../db/d1Sql'
import { percentileAt } from './fixTime'
import { tenants, weeklySnapshots } from '../db/schema.d1'
import { clockStartExpr, dueAtExpr, tierExpr } from '../lib/priority'
import { KEV_ALERT } from '../lib/alertSignals'
import { addWeeks, finishedWeeks, weekBounds, weekStartOf, type WeekMetrics } from '../lib/weekly'
import { baselineSummary } from './securityBaseline'
import { MYCERT_ORIGIN } from '../lib/mycert'

type DB = ReturnType<typeof getDb>

export const MAX_BACKFILL = 12

const OPEN_AT_END = sql`("events"."status" IN ('open', 'in_progress') OR COALESCE("events"."resolved_at", "events"."updated_at") >= w.e)`
const IN_WEEK = (col: string) => sql.raw(`(${col} >= w.s AND ${col} < w.e)`)

/** Metrics of the given weeks for one tenant, in one statement. `prevTotals` (live records of the week
 *  before) give devices removed. */
export function computeWeeks(db: DB, tenantId: string, weekStarts: string[], prevTotals: Map<string, number> = new Map()): Promise<Map<string, WeekMetrics>> {
  return computeWindows(db, tenantId, weekStarts.map((w) => {
    const b = weekBounds(w)
    return { key: w, s: b.start.toISOString(), e: b.end.toISOString(), prevTotal: prevTotals.get(addWeeks(w, -1)) }
  }))
}

/** The same metrics for any windows [s, e), keyed by `key`: the Monthly's 7-day spans clipped to the month
 *  (services/reportData.ts). prevTotal: the devices at the window before, for devices removed (none: null). */
export async function computeWindows(db: DB, tenantId: string, windows: Array<{ key: string; s: string; e: string; prevTotal?: number }>): Promise<Map<string, WeekMetrics>> {
  const out = new Map<string, WeekMetrics>()
  if (!windows.length) return out
  const weeks = windows.map((w) => ({ week_start: w.key, s: w.s, e: w.e }))
  const prevOf = new Map(windows.map((w) => [w.key, w.prevTotal]))
  // D1 has no percentile_cont: each week returns the one or two resolve times a median needs (ranked in SQL), interpolated below.
  const hours = sql`(unixepoch("events"."resolved_at", 'subsec') - unixepoch(${clockStartExpr}, 'subsec')) / 3600.0`
  const res = await rows<{ week_start: string; ev: Record<string, number | null>; med: Array<[number, number, number]> | null; by_type: Record<string, number>; assets_total: number; assets_added: number; posture_score: number | null; mycert_new: number; mycert_touching: number }>(db, sql`
    WITH w AS (SELECT json_extract(j.value, '$.week_start') AS week_start, json_extract(j.value, '$.s') AS s, json_extract(j.value, '$.e') AS e FROM json_each(${JSON.stringify(weeks)}) j)
    SELECT w.week_start,
      (SELECT json_object(
          'open_end', count(*) FILTER (WHERE ${OPEN_AT_END}),
          't1', count(*) FILTER (WHERE ${OPEN_AT_END} AND ${tierExpr} = 1),
          't2', count(*) FILTER (WHERE ${OPEN_AT_END} AND ${tierExpr} = 2),
          't3', count(*) FILTER (WHERE ${OPEN_AT_END} AND ${tierExpr} = 3),
          't4', count(*) FILTER (WHERE ${OPEN_AT_END} AND ${tierExpr} = 4),
          -- nested: D1 allows json_object 32 arguments (16 pairs)
          'sev', json_object(
            'critical', count(*) FILTER (WHERE ${OPEN_AT_END} AND "events"."severity" = 'critical'),
            'high', count(*) FILTER (WHERE ${OPEN_AT_END} AND "events"."severity" = 'high'),
            'medium', count(*) FILTER (WHERE ${OPEN_AT_END} AND "events"."severity" = 'medium'),
            'low', count(*) FILTER (WHERE ${OPEN_AT_END} AND "events"."severity" = 'low')),
          'overdue_end', count(*) FILTER (WHERE ${OPEN_AT_END} AND ${dueAtExpr} < w.e),
          'overdue_fix_end', count(*) FILTER (WHERE ${OPEN_AT_END} AND ${dueAtExpr} < w.e AND ${tierExpr} <= 3),
          'kev_open_end', count(*) FILTER (WHERE ${OPEN_AT_END} AND ${KEV_ALERT}),
          'new', count(*) FILTER (WHERE ${IN_WEEK('"events"."first_seen"')}),
          'resolved', count(*) FILTER (WHERE "events"."status" = 'resolved' AND ${IN_WEEK('"events"."resolved_at"')}),
          'closed_other', count(*) FILTER (WHERE "events"."status" IN ('false_positive', 'accepted_risk') AND ${IN_WEEK('"events"."resolved_at"')}),
          'on_time', count(*) FILTER (WHERE "events"."status" = 'resolved' AND ${IN_WEEK('"events"."resolved_at"')} AND "events"."resolved_at" <= ${dueAtExpr}),
          'sightings_new', count(*) FILTER (WHERE "events"."event_type" = 'cti_match' AND "events"."details"->>'match_kind' = 'sighting' AND ${IN_WEEK('"events"."first_seen"')})
        )
        FROM "events" JOIN "assets" ON "assets"."asset_id" = "events"."asset_id"
        WHERE "assets"."tenant_id" = ${tenantId} AND "events"."first_seen" < w.e) AS ev,
      (SELECT json_group_array(json_array(r.rnk, r.hrs, r.n)) FROM (
          SELECT ${hours} AS hrs, row_number() OVER (ORDER BY ${hours}) AS rnk, count(*) OVER () AS n
          FROM "events" JOIN "assets" ON "assets"."asset_id" = "events"."asset_id"
          WHERE "assets"."tenant_id" = ${tenantId} AND "events"."first_seen" < w.e AND "events"."status" = 'resolved'
            AND ${IN_WEEK('"events"."resolved_at"')} AND "events"."resolved_at" >= ${clockStartExpr}) r
        WHERE r.rnk - 1 IN ((r.n - 1) / 2, r.n / 2)) AS med,
      (SELECT json_group_object(t, n) FROM (
          SELECT "events"."event_type" AS t, count(*) AS n
          FROM "events" JOIN "assets" ON "assets"."asset_id" = "events"."asset_id"
          WHERE "assets"."tenant_id" = ${tenantId} AND "events"."first_seen" < w.e AND ${OPEN_AT_END}
          GROUP BY 1) x) AS by_type,
      (SELECT count(*) FROM "assets" a WHERE a.tenant_id = ${tenantId} AND a.created_at < w.e
        -- an asset retired, lost or disposed before that week ended no longer counts (lib/assetLifecycle.ts)
        AND NOT (a.lifecycle IN ('retired', 'lost', 'disposed') AND COALESCE(a.lifecycle_at, a.updated_at) < w.e)
        -- nor one archived before then and not seen since (scalar max() is NULL when an argument is: each side falls back to the other)
        AND NOT (a.archived_at IS NOT NULL AND a.archived_at < w.e
          AND COALESCE(max(COALESCE(a.last_scanned, a.inventory_collected_at), COALESCE(a.inventory_collected_at, a.last_scanned)), '') <= a.archived_at)) AS assets_total,
      (SELECT count(*) FROM "assets" a WHERE a.tenant_id = ${tenantId} AND a.created_at >= w.s AND a.created_at < w.e) AS assets_added,
      (SELECT p.overall_score FROM posture_metrics p WHERE p.tenant_id = ${tenantId} AND p.timestamp >= w.s AND p.timestamp < w.e
        ORDER BY p.timestamp DESC LIMIT 1) AS posture_score,
      (SELECT count(*) FROM ti_events te WHERE te.origin = ${MYCERT_ORIGIN} AND te.published_at >= w.s AND te.published_at < w.e) AS mycert_new,
      (SELECT count(DISTINCT c.ti_event_id)
         FROM "events" JOIN "assets" ON "assets"."asset_id" = "events"."asset_id"
         JOIN event_cti_indicators l ON l.event_id = "events"."event_id"
         JOIN cti_indicators c ON c.indicator_id = l.indicator_id
         JOIN ti_events te ON te.ti_event_id = c.ti_event_id AND te.origin = ${MYCERT_ORIGIN}
         WHERE "assets"."tenant_id" = ${tenantId} AND "events"."first_seen" < w.e AND ${OPEN_AT_END}) AS mycert_touching
    FROM w`, { ev: 'json', med: 'json', by_type: 'json' })
  for (const r of res) {
    const e = r.ev ?? {}
    const n = (k: string) => Number(e[k] ?? 0)
    // the nested severity object (a JSON string when the driver does not parse nested JSON)
    const sevRaw = (e as Record<string, unknown>)['sev']
    const sevObj = (typeof sevRaw === 'string' ? JSON.parse(sevRaw) : sevRaw ?? {}) as Record<string, number>
    const sev = (k: string) => Number(sevObj[k] ?? 0)
    const resolved = n('resolved')
    const prev = prevOf.get(r.week_start)
    const at = new Map((r.med ?? []).map(([rank, h]) => [Number(rank) - 1, Number(h)]))
    const nMed = r.med?.length ? Number(r.med[0]![2]) : 0
    const mid = percentileAt(nMed, 0.5, (i) => at.get(i)!)
    const median = mid == null ? null : Math.round(mid * 10) / 10
    out.set(r.week_start, {
      assets_total: Number(r.assets_total), assets_added: Number(r.assets_added),
      assets_removed: prev == null ? null : Math.max(0, prev + Number(r.assets_added) - Number(r.assets_total)),
      open_end: n('open_end'),
      open_by_tier: { 1: n('t1'), 2: n('t2'), 3: n('t3'), 4: n('t4') },
      open_by_severity: { critical: sev('critical'), high: sev('high'), medium: sev('medium'), low: sev('low') },
      open_by_type: Object.fromEntries(Object.entries(r.by_type ?? {}).map(([k, v]) => [k, Number(v)])),
      overdue_end: n('overdue_end'), overdue_fix_end: n('overdue_fix_end'), new: n('new'), resolved, closed_other: n('closed_other'),
      median_resolve_hours: median, on_time: n('on_time'), on_time_pct: resolved ? Math.round((n('on_time') / resolved) * 100) : null,
      kev_open_end: n('kev_open_end'), sightings_new: n('sightings_new'),
      mycert_new: Number(r.mycert_new ?? 0), mycert_touching: Number(r.mycert_touching ?? 0),
      posture_score: r.posture_score == null ? null : Number(r.posture_score),
    })
  }
  return out
}

/** Record every tenant's missing finished weeks (the last MAX_BACKFILL), each tenant from its first week.
 *  A week recorded within a day of its end is "live"; later ones are reconstructed. Returns how many. */
export async function recordWeeks(db: DB, now: Date = new Date()): Promise<{ weeks: number; tenants: number; live: Array<{ tenantId: string; weekStart: string }> }> {
  const candidates = finishedWeeks(now, MAX_BACKFILL)
  // not a suspended tenant (services/tenantStatus.ts): its missing weeks are filled in once it is reactivated
  const rows = await db.select({ tenantId: tenants.tenantId, createdAt: tenants.createdAt }).from(tenants).where(eq(tenants.isActive, true))
  const have = await db.select({ tenantId: weeklySnapshots.tenantId, weekStart: weeklySnapshots.weekStart, metrics: weeklySnapshots.metrics, backfilled: weeklySnapshots.backfilled })
    .from(weeklySnapshots).where(gte(weeklySnapshots.weekStart, addWeeks(candidates[0]!, -1)))
  let weeks = 0, touched = 0
  const inserts = []
  const out: Array<{ tenantId: string; weekStart: string }> = []      // weeks recorded as they ended
  for (const t of rows) {
    const firstWeek = weekStartOf(t.createdAt)
    const mine = have.filter((h) => h.tenantId === t.tenantId)
    const missing = candidates.filter((w) => w >= firstWeek && !mine.some((h) => h.weekStart === w))
    if (!missing.length) continue
    const prevTotals = new Map(mine.filter((h) => !h.backfilled).map((h) => [h.weekStart, Number((h.metrics as WeekMetrics).assets_total)]))
    const computed = await computeWeeks(db, t.tenantId, missing, prevTotals)
    let baseline: Awaited<ReturnType<typeof baselineSummary>> | null = null
    for (const [weekStart, metrics] of computed) {
      const live = now.getTime() - weekBounds(weekStart).end.getTime() < 86_400_000
      if (live) {                                           // settings as they are now: only for the week just ended
        baseline ??= await baselineSummary(db, t.tenantId)
        metrics.baseline_pct = baseline.percent
        metrics.baseline_at_target = baseline.assessed ? baseline.at_target : null
      }
      inserts.push(db.insert(weeklySnapshots).values({ tenantId: t.tenantId, weekStart, metrics, backfilled: !live })
        .onConflictDoNothing({ target: [weeklySnapshots.tenantId, weeklySnapshots.weekStart] }))
      if (live) out.push({ tenantId: t.tenantId, weekStart })
      weeks++
    }
    touched++
  }
  if (inserts.length) await db.batch(inserts as [typeof inserts[number], ...typeof inserts])
  return { weeks, tenants: touched, live: out }
}

export interface WeeklyView {
  weeks: Array<{ week_start: string; metrics: WeekMetrics; backfilled: boolean }>   // newest first
  current: { week_start: string; metrics: WeekMetrics }                              // this week so far
}

/** A tenant's recorded weeks (newest first) and this week so far. */
export async function weeklyView(db: DB, tenantId: string, limit = 12): Promise<WeeklyView> {
  const cw = weekStartOf(new Date())
  const [rows, current] = await Promise.all([
    db.select().from(weeklySnapshots).where(eq(weeklySnapshots.tenantId, tenantId)).orderBy(descPg(weeklySnapshots.weekStart)).limit(limit),
    computeWeeks(db, tenantId, [cw]),
  ])
  return {
    weeks: rows.map((r) => ({ week_start: r.weekStart, metrics: r.metrics as WeekMetrics, backfilled: r.backfilled })),
    current: { week_start: cw, metrics: current.get(cw)! },
  }
}
