/**
 * Security posture score, version 2 (declared in docs/plans/2026-12-30-posture-score-v2.md).
 *
 * Per open alert a risk weight r = severity × threat × asset criticality × internet exposure. Three parts, 0-100:
 *   Exposure  (50%) = 100 × e^(−D / 20), D = 100 × Σr ÷ in-service assets seen in the last 30 days
 *   On time   (25%) = 100 × (1 − Σr past SLA ÷ Σr open)
 *   Coverage  (25%) = mean of: agents reporting ÷ deployed (when any), devices with a known type ÷ in service,
 *                     devices seen in 7 days ÷ in service, devices reviewed (confirmed into My Assets) ÷ in service
 * A new-device review is not a weakness: it counts under Coverage (devices reviewed), never as risk.
 * Overall = round(0.5 E + 0.25 T + 0.25 C). Act now (open P1, and P2 on internet-facing assets) is shown beside it,
 * never averaged. Every organisation-level score reads this file: /posture, the nightly snapshot, the Organisations
 * table and the chatbot overview.
 */
import { and, eq, isNull, sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, isoShift } from '../db/d1Sql'
import { agents, assets, events } from '../db/schema.d1'
import { isOpenEvent } from '../lib/eventStatus'
import { inService } from '../lib/assetLifecycle'
import { dueAtExpr, tierExpr } from '../lib/priority'
import { agentLiveness } from '../lib/agentLiveness'

export const POSTURE_VERSION = 2
export const WEIGHTS = { exposure: 0.5, on_time: 0.25, coverage: 0.25 } as const
/** D at which Exposure is 100 × e^-1 ≈ 37: the starting value, to be tuned against history */
export const EXPOSURE_SCALE = 20

// ── the risk weight of one alert (needs assets joined on events.asset_id) ──
const severityFactor = sql`(CASE ${events.severity} WHEN 'critical' THEN 1.0 WHEN 'high' THEN 0.5 WHEN 'medium' THEN 0.2 ELSE 0.05 END)`
/** EPSS of the alert: the package alert's highest, or an older one-CVE alert's own; 0 when unknown */
const epss = sql`(CASE WHEN json_type(${events.details}, '$.max_epss') IN ('integer', 'real') THEN CAST(${events.details}->>'max_epss' AS REAL)
  WHEN json_type(${events.details}, '$.epss_score') IN ('integer', 'real') THEN CAST(${events.details}->>'epss_score' AS REAL) ELSE 0 END)`
const threatFactor = sql`(CASE WHEN ${tierExpr} = 1 THEN 5.0 WHEN ${tierExpr} = 2 THEN 4.0 ELSE 1.0 + 3.0 * MIN(MAX(${epss}, 0.0), 1.0) END)`
const criticalityFactor = sql`(0.5 + COALESCE(${assets.criticalityScore}, 5) / 10.0)`
const exposureFactor = sql`(CASE WHEN ${assets.isInternetFacing} THEN 1.5 ELSE 1.0 END)`
export const riskExpr = sql<number>`(${severityFactor} * ${threatFactor} * ${criticalityFactor} * ${exposureFactor})`
export const overdueExpr = sql`${NOW_ISO} > ${dueAtExpr}`
/** The alerts the risk counts: every open alert but a new-device review (that is Coverage: devices reviewed) */
export const scoredAlert = sql`${events.eventType} <> 'new_device'`
/** Reviewed: a person confirmed the device into My Assets; the rest are the Dashboard's Unreviewed devices. Not "no open
 *  new-device alert": that alert also closes by itself after 14 days unseen, with no one having looked (needs assets in the FROM) */
export const reviewedDevice = sql`(${assets.inMyAssets} = 1)`
export const actNowExpr = sql`(${tierExpr} = 1 OR (${tierExpr} = 2 AND ${assets.isInternetFacing}))`

export interface PostureInputs {
  risk: number; riskOverdue: number; actNow: number
  inService: number; assessed: number; seen7d: number; typed: number; reviewed: number
  agentsDeployed: number; agentsOnline: number
}

export interface PostureParts {
  version: number
  score: number
  exposure: number
  on_time: number
  coverage: number | null
  act_now: number
  risk: number
  risk_per_100_devices: number
  assessed_assets: number
  coverage_parts: {
    agents: { online: number; deployed: number } | null
    typed: { count: number; total: number }
    seen_7d: { count: number; total: number }
    reviewed: { count: number; total: number }
  }
}

const EMPTY: PostureInputs = { risk: 0, riskOverdue: 0, actNow: 0, inService: 0, assessed: 0, seen7d: 0, typed: 0, reviewed: 0, agentsDeployed: 0, agentsOnline: 0 }
const round1 = (n: number) => Math.round(n * 10) / 10

/** PURE. The score from its inputs (docs/plans/2026-12-30-posture-score-v2.md). */
export function combinePosture(i: PostureInputs): PostureParts {
  const d = 100 * i.risk / Math.max(i.assessed, 1)
  const exposure = Math.round(100 * Math.exp(-d / EXPOSURE_SCALE))
  const onTime = i.risk > 0 ? Math.round(100 * (1 - i.riskOverdue / i.risk)) : 100
  // no in-service device: nothing to measure, Coverage is left out (the doc's rule), agents or not
  const shares = i.inService > 0 ? [
    i.agentsDeployed > 0 ? i.agentsOnline / i.agentsDeployed : null,
    i.typed / i.inService,
    i.seen7d / i.inService,
    i.reviewed / i.inService,
  ].filter((x): x is number => x != null) : []
  const coverage = shares.length ? Math.round(100 * shares.reduce((s, x) => s + x, 0) / shares.length) : null
  const score = coverage == null
    ? Math.round((WEIGHTS.exposure * exposure + WEIGHTS.on_time * onTime) / (WEIGHTS.exposure + WEIGHTS.on_time))
    : Math.round(WEIGHTS.exposure * exposure + WEIGHTS.on_time * onTime + WEIGHTS.coverage * coverage)
  return {
    version: POSTURE_VERSION,
    score: Math.max(0, Math.min(100, score)),
    exposure, on_time: onTime, coverage,
    act_now: i.actNow,
    risk: round1(i.risk),
    risk_per_100_devices: round1(d),
    assessed_assets: i.assessed,
    coverage_parts: {
      agents: i.agentsDeployed > 0 ? { online: i.agentsOnline, deployed: i.agentsDeployed } : null,
      typed: { count: i.typed, total: i.inService },
      seen_7d: { count: i.seen7d, total: i.inService },
      reviewed: { count: i.reviewed, total: i.inService },
    },
  }
}

export const seenSince = (since: SQL) => sql`(${assets.lastScanned} >= ${since} OR ${assets.inventoryCollectedAt} >= ${since})`

/**
 * The inputs per tenant (key: tenant id), or for the scope as a whole (key ''), in four grouped queries whatever
 * the number of tenants. tenantId narrows to one tenant; byTenant groups (the Organisations table).
 */
export async function postureInputs(db: DB, opts: { tenantId?: string; byTenant?: boolean } = {}): Promise<Map<string, PostureInputs>> {
  const scope = opts.tenantId ? eq(assets.tenantId, opts.tenantId) : undefined
  const key = opts.byTenant ? assets.tenantId : sql<string>`''`
  const [alertRows, assetRows, agentRows] = await Promise.all([
    db.select({
        key,
        risk: sql<number>`COALESCE(sum(${riskExpr}), 0)`,
        riskOverdue: sql<number>`COALESCE(sum(${riskExpr}) filter (where ${overdueExpr}), 0)`,
        actNow: sql<number>`count(*) filter (where ${actNowExpr})`,
      })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scope, isOpenEvent(), inService(), scoredAlert))
      .groupBy(key),
    db.select({
        key,
        inService: sql<number>`count(*)`,
        assessed: sql<number>`count(*) filter (where ${seenSince(isoShift('-30 days'))})`,
        seen7d: sql<number>`count(*) filter (where ${seenSince(isoShift('-7 days'))})`,
        typed: sql<number>`count(*) filter (where ${assets.deviceType} <> 'unknown')`,
        reviewed: sql<number>`count(*) filter (where ${reviewedDevice})`,
      })
      .from(assets).where(and(scope, inService())).groupBy(key),
    db.select({ tenantId: agents.tenantId, kind: agents.kind, lastHeartbeat: agents.lastHeartbeat })
      .from(agents).where(and(opts.tenantId ? eq(agents.tenantId, opts.tenantId) : undefined, isNull(agents.retiredAt))),
  ])
  const out = new Map<string, PostureInputs>()
  const get = (k: string) => {
    let v = out.get(k)
    if (!v) { v = { ...EMPTY }; out.set(k, v) }
    return v
  }
  for (const r of alertRows) Object.assign(get(String(r.key ?? '')), { risk: Number(r.risk), riskOverdue: Number(r.riskOverdue), actNow: Number(r.actNow) })
  for (const r of assetRows) Object.assign(get(String(r.key ?? '')), { inService: Number(r.inService), assessed: Number(r.assessed), seen7d: Number(r.seen7d), typed: Number(r.typed), reviewed: Number(r.reviewed) })
  const now = Date.now()
  for (const a of agentRows) {
    const v = get(opts.byTenant ? String(a.tenantId ?? '') : '')
    v.agentsDeployed++
    if (agentLiveness(a.lastHeartbeat, a.kind, now) === 'online') v.agentsOnline++
  }
  return out
}


/** One scope's score: a tenant, or every tenant together when tenantId is not given. */
export async function postureOf(db: DB, tenantId?: string): Promise<PostureParts> {
  const m = await postureInputs(db, { tenantId })
  return combinePosture(m.get('') ?? EMPTY)
}

/** Each tenant's score, for the Organisations table (a tenant with nothing yet scores as empty). */
export async function postureByTenant(db: DB): Promise<Map<string, PostureParts>> {
  const m = await postureInputs(db, { byTenant: true })
  return new Map([...m].map(([k, v]) => [k, combinePosture(v)]))
}
export const emptyPosture = () => combinePosture(EMPTY)

/** The alert types carrying the most risk, as shares of Σr (the "biggest contributors" on the card). */
export async function riskByType(db: DB, tenantId?: string, limit = 3): Promise<Array<{ event_type: string; share: number; count: number }>> {
  const rowsOut = await db.select({ type: events.eventType, risk: sql<number>`sum(${riskExpr})`, count: sql<number>`count(*)` })
    .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(tenantId ? eq(assets.tenantId, tenantId) : undefined, isOpenEvent(), inService(), scoredAlert))
    .groupBy(events.eventType)
  const total = rowsOut.reduce((s, r) => s + Number(r.risk), 0)
  return rowsOut.sort((a, b) => Number(b.risk) - Number(a.risk)).slice(0, limit)
    .map((r) => ({ event_type: r.type, share: total > 0 ? Math.round((Number(r.risk) / total) * 100) : 0, count: Number(r.count) }))
}

/**
 * The trend: each day's Exposure and On time rebuilt from the alerts open at that day's end (raised by then, not
 * closed before it; false positives never), over the in-service assets that existed then; Coverage is today's
 * (past agent and scan status is not kept). Returns one score per day, oldest first.
 */
export async function postureHistory(db: DB, tenantId: string | undefined, days: number, now = new Date()): Promise<Array<{ at: Date; parts: PostureParts }>> {
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const since = new Date(now); since.setDate(since.getDate() - days)
  const [alertRows, assetRows, today] = await Promise.all([
    db.select({ r: riskExpr, firstSeen: events.firstSeen, resolvedAt: events.resolvedAt, dueAt: dueAtExpr })
      .from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(scope, inService(), scoredAlert, sql`${events.status} <> 'false_positive'`,
        sql`(${events.resolvedAt} IS NULL OR ${events.resolvedAt} >= ${since.toISOString()})`)),
    db.select({ createdAt: assets.createdAt, seen30: sql<number>`${seenSince(isoShift('-30 days'))}` })
      .from(assets).where(and(scope, inService())),
    postureInputs(db, { tenantId }),
  ])
  const base = today.get('') ?? EMPTY
  const out: Array<{ at: Date; parts: PostureParts }> = []
  for (let i = days - 1; i >= 0; i--) {
    const dayEnd = new Date(now); dayEnd.setDate(dayEnd.getDate() - i); dayEnd.setHours(23, 59, 59, 999)
    const t = Math.min(dayEnd.getTime(), now.getTime())
    let risk = 0, riskOverdue = 0
    for (const a of alertRows) {
      if (new Date(a.firstSeen as unknown as string).getTime() > t) continue
      if (a.resolvedAt && new Date(a.resolvedAt as unknown as string).getTime() <= t) continue
      const r = Number(a.r)
      risk += r
      if (a.dueAt && Date.parse(String(a.dueAt)) < t) riskOverdue += r
    }
    const existed = assetRows.filter((a) => a.createdAt && new Date(a.createdAt as unknown as string).getTime() <= t)
    const assessed = existed.filter((a) => Number(a.seen30) === 1).length
    // coverage inputs stay today's (base); exposure and on time are the day's own
    out.push({ at: dayEnd, parts: combinePosture({ ...base, risk, riskOverdue, assessed }) })
  }
  return out
}
