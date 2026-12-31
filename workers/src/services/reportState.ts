/**
 * services/reportState.ts: the reports' "now" figures (docs/plans/2026-12-31-reports-split-design.md §6, §13.1), with
 * the same rules as the pages that show them:
 *   by tier, unowned           the Alerts page's priority cards (routes/events.ts stats/summary by_tier)
 *   fixes / reviews past SLA   its Fixes past SLA (P1-P3) and Reviews past SLA (P4)
 *   critical threats           the Dashboard's (P1 + P2)
 *   most urgent, posture       the posture card (services/postureScore.ts)
 *   urgent on the internet     its P2 part: flaws attackers are using on a device in service reachable from the internet
 *   due in 7 days              the Alerts "SLA due in 7 days" view
 */
import { and, eq, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, isoShift } from '../db/d1Sql'
import { assets, events } from '../db/schema.d1'
import { inService } from '../lib/assetLifecycle'
import { isOpenEvent, unownedCondition } from '../lib/eventStatus'
import { dueAtExpr, tierExpr } from '../lib/priority'
import { postureOf, type PostureParts } from './postureScore'

type Tiers = Record<'1' | '2' | '3' | '4', number>

export interface ReportState {
  open_total: number
  by_tier: Tiers
  by_tier_unassigned: Tiers
  critical_threats: number
  most_urgent: number
  /** P2s on a device in service reachable from the internet: the urgent change window's (counted, not most urgent less P1) */
  urgent_internet: number
  fixes_past_sla: number
  fixes_past_sla_unassigned: number
  reviews_past_sla: number
  due_7d: number
  posture: PostureParts
}

const late = sql`${NOW_ISO} > ${dueAtExpr}`

export async function reportState(db: DB, tenantId: string | undefined): Promise<ReportState> {
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const [rows, posture] = await Promise.all([
    db.select({
        tier: sql<number>`${tierExpr}`,
        n: sql<number>`count(*)`,
        unowned: sql<number>`count(*) filter (where ${unownedCondition})`,
        late: sql<number>`count(*) filter (where ${late})`,
        lateUnowned: sql<number>`count(*) filter (where ${late} and ${unownedCondition})`,
        due7: sql<number>`count(*) filter (where ${dueAtExpr} between ${NOW_ISO} and ${isoShift('+7 days')})`,
        urgentInternet: sql<number>`count(*) filter (where ${assets.isInternetFacing} and ${inService()})`,
      })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scope, isOpenEvent())).groupBy(sql`1`),
    postureOf(db, tenantId),
  ])
  const by_tier: Tiers = { 1: 0, 2: 0, 3: 0, 4: 0 }
  const by_tier_unassigned: Tiers = { 1: 0, 2: 0, 3: 0, 4: 0 }
  let fixes = 0, fixesUnowned = 0, reviews = 0, due7 = 0, urgentInternet = 0
  for (const r of rows) {
    const k = String(r.tier) as keyof Tiers
    by_tier[k] = Number(r.n); by_tier_unassigned[k] = Number(r.unowned)
    if (Number(r.tier) <= 3) { fixes += Number(r.late); fixesUnowned += Number(r.lateUnowned) } else reviews += Number(r.late)
    due7 += Number(r.due7)
    if (Number(r.tier) === 2) urgentInternet = Number(r.urgentInternet)
  }
  return {
    open_total: by_tier[1] + by_tier[2] + by_tier[3] + by_tier[4],
    by_tier, by_tier_unassigned,
    critical_threats: by_tier[1] + by_tier[2],
    most_urgent: posture.act_now,
    urgent_internet: urgentInternet,
    fixes_past_sla: fixes, fixes_past_sla_unassigned: fixesUnowned, reviews_past_sla: reviews,
    due_7d: due7,
    posture,
  }
}
