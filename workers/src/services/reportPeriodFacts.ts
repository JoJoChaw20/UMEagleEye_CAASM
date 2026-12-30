/**
 * services/reportPeriodFacts.ts: what happened in a closed week or month [start, end) (docs/plans/2026-12-31-reports-split-design.md
 * §5, §7.3, §7.4), with the Weekly summary page's rules (services/weekly.ts) for opened, resolved and on time.
 *
 *   fell due / met     SLA attainment: alerts whose due date falls in the window, and those resolved by it. A still-open
 *                      late alert stays in fell due, so a growing backlog cannot flatter the share. False positives and
 *                      accepted risk are decisions, not fixes, and are left out (as on the SLA performance page).
 *                      The headline attainment covers fixes (P1-P3); each priority, P4 reviews included, has its own row.
 *   late now           open alerts past their due date today, by how late (lib/reportRules.ts ageBand)
 *   median fix hours   the SLA performance page for the same window (slaPerformanceBetween)
 *   changes, packages  first seen (or closed) in the window
 * One aggregate statement for the counts, one for MyCERT, plus the SLA performance figures.
 */
import { and, eq, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO } from '../db/d1Sql'
import { assets, events } from '../db/schema.d1'
import { DIRECT_INTEL, KEV_ALERT } from '../lib/alertSignals'
import { isOpenEvent } from '../lib/eventStatus'
import { MYCERT_ORIGIN } from '../lib/mycert'
import { PACKAGE_SHAPE } from '../lib/packageAlerts'
import { dueAtExpr, tierExpr } from '../lib/priority'
import { pct, type AgeBand } from '../lib/reportRules'
import { slaPerformanceBetween } from './slaPerformance'

type Tier = 1 | 2 | 3 | 4
export interface PriorityFacts {
  tier: Tier
  fell_due: number
  met: number
  attainment_pct: number | null
  median_fix_hours: number | null
  late_now: Record<AgeBand, number>
}

export interface PeriodFacts {
  opened: number
  resolved: number
  closed_other: number
  resolved_on_time: number
  /** fixes (P1 to P3) first seen and resolved in the window: the Executive's pace on the late ones */
  fixes_opened: number
  fixes_resolved: number
  on_time_pct: number | null
  fell_due: number
  met_by_due: number
  attainment_pct: number | null
  median_fix_hours: number | null
  by_priority: PriorityFacts[]
  changes: { new_devices: number; new_ports: number; identity_changes: number; new_exploited: number; new_intel: number; mycert_touching: number }
  packages: { opened: number; closed: number }
}

export async function periodFacts(db: DB, tenantId: string | undefined, start: string, end: string): Promise<PeriodFacts> {
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const within = (col: unknown) => sql`(${col} >= ${start} AND ${col} < ${end})`
  const firstSeen = within(events.firstSeen)
  const closedIn = within(events.resolvedAt)
  const resolved = sql`(${events.status} = 'resolved' AND ${closedIn})`
  const fellDue = sql`(${within(dueAtExpr)} AND ${events.status} NOT IN ('false_positive', 'accepted_risk'))`
  // whole days late today; the bands are ageBand's (up to 30, 31 to 90, over 90)
  const daysLate = sql`CAST((unixepoch(${NOW_ISO}) - unixepoch(${dueAtExpr})) / 86400 AS INTEGER)`
  const lateNow = sql`(${isOpenEvent()} AND ${NOW_ISO} > ${dueAtExpr})`
  const n = (cond: unknown) => sql<number>`count(*) filter (where ${cond})`

  const [rows, mycert, sla] = await Promise.all([
    db.select({
        tier: sql<number>`${tierExpr}`,
        opened: n(firstSeen),
        resolved: n(resolved),
        closedOther: n(sql`${events.status} IN ('false_positive', 'accepted_risk') AND ${closedIn}`),
        onTime: n(sql`${resolved} AND ${events.resolvedAt} <= ${dueAtExpr}`),
        fellDue: n(fellDue),
        met: n(sql`${fellDue} AND ${events.status} = 'resolved' AND ${events.resolvedAt} <= ${dueAtExpr}`),
        late30: n(sql`${lateNow} AND ${daysLate} <= 30`),
        late90: n(sql`${lateNow} AND ${daysLate} > 30 AND ${daysLate} <= 90`),
        lateOver: n(sql`${lateNow} AND ${daysLate} > 90`),
        newDevices: n(sql`${events.eventType} = 'new_device' AND ${firstSeen}`),
        newPorts: n(sql`${events.eventType} = 'port_opened' AND ${firstSeen}`),
        identity: n(sql`${events.eventType} = 'config_change' AND ${events.details}->>'changed_attribute' IN ('mac_address', 'hostname') AND ${firstSeen}`),
        exploited: n(sql`${KEV_ALERT} AND ${firstSeen}`),
        intel: n(sql`${DIRECT_INTEL} AND ${firstSeen}`),
        pkgOpened: n(sql`${events.details}->>'shape' = ${PACKAGE_SHAPE} AND ${firstSeen}`),
        pkgClosed: n(sql`${events.details}->>'shape' = ${PACKAGE_SHAPE} AND ${events.status} IN ('resolved', 'false_positive', 'accepted_risk') AND ${closedIn}`),
      })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(scope).groupBy(sql`1`),
    // MyCERT warnings that concern us: those linked to an alert open at the window's end (services/weekly.ts mycert_touching)
    db.select({ n: sql<number>`count(DISTINCT c.ti_event_id)` })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .innerJoin(sql`event_cti_indicators l`, sql`l.event_id = ${events.eventId}`)
      .innerJoin(sql`cti_indicators c`, sql`c.indicator_id = l.indicator_id`)
      .innerJoin(sql`ti_events te`, sql`te.ti_event_id = c.ti_event_id AND te.origin = ${MYCERT_ORIGIN}`)
      .where(and(scope, sql`${events.firstSeen} < ${end}`,
        sql`(${events.status} IN ('open', 'in_progress') OR COALESCE(${events.resolvedAt}, ${events.updatedAt}) >= ${end})`)),
    slaPerformanceBetween(db, tenantId, start, end),
  ])

  const byTier = new Map(rows.map(r => [Number(r.tier), r]))
  const sum = (k: keyof typeof rows[number], tiers: number[] = [1, 2, 3, 4]) => tiers.reduce((s, t) => s + Number(byTier.get(t)?.[k] ?? 0), 0)
  const by_priority: PriorityFacts[] = ([1, 2, 3, 4] as const).map(tier => {
    const r = byTier.get(tier)
    const fell = Number(r?.fellDue ?? 0), met = Number(r?.met ?? 0)
    return {
      tier, fell_due: fell, met, attainment_pct: pct(met, fell),
      median_fix_hours: sla.by_priority.find(p => p.tier === tier)?.mttr_hours ?? null,
      late_now: { d0_30: Number(r?.late30 ?? 0), d31_90: Number(r?.late90 ?? 0), d90p: Number(r?.lateOver ?? 0) },
    }
  })
  const fixes = [1, 2, 3]
  // "fixed on time" is about fixes (P1 to P3), like the attainment; resolved counts every priority (the backlog's flow)
  const resolvedN = sum('resolved'), onTime = sum('onTime', fixes)
  const fellDueN = sum('fellDue', fixes), metN = sum('met', fixes)
  return {
    opened: sum('opened'), resolved: resolvedN, closed_other: sum('closedOther'),
    resolved_on_time: onTime, on_time_pct: pct(onTime, sum('resolved', fixes)),
    fixes_opened: sum('opened', fixes), fixes_resolved: sum('resolved', fixes),
    fell_due: fellDueN, met_by_due: metN, attainment_pct: pct(metN, fellDueN),
    median_fix_hours: sla.totals.mttr_hours,
    by_priority,
    changes: {
      new_devices: sum('newDevices'), new_ports: sum('newPorts'), identity_changes: sum('identity'),
      new_exploited: sum('exploited'), new_intel: sum('intel'), mycert_touching: Number(mycert[0]?.n ?? 0),
    },
    packages: { opened: sum('pkgOpened'), closed: sum('pkgClosed') },
  }
}
