/**
 * services/reportDomains.ts: the SBOM and threat-intel parts of the reports (docs/plans/2026-12-31-reports-split-design.md
 * §9.3), with the rules of their pages:
 *   sbomSummary         the SBOM page's tiles (routes/sbom.ts GET /computers): package alerts exploited (P2), fixes past
 *                       SLA, open; the upgrades that clear the most computers; computers with an SBOM of those listed
 *   threatIntelSummary  the Threat intel page's matches (routes/cti.ts GET /stats): open, past due, owned by no one
 *   feedHealth          each feed the nightly chain loads, and whether its last run worked (the page's Feed health)
 */
import { and, eq, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, rows as sqlRows } from '../db/d1Sql'
import { assets, events } from '../db/schema.d1'
import { isOpenEvent, unownedCondition } from '../lib/eventStatus'
import { PACKAGE_SHAPE } from '../lib/packageAlerts'
import { DIRECT_INTEL } from '../lib/alertSignals'
import { MYCERT_ORIGIN } from '../lib/mycert'
import { dueAtExpr, tierExpr } from '../lib/priority'
import { ACTIVE_FEEDS, LAST_INGEST_KEY, type LastIngest } from './cti'

export interface FeedState { source: string; ok: boolean | null; last_ok_at: string | null }

/** PURE. Each active feed's state from the last nightly run's record (null before the first). */
export function feedStates(last: LastIngest | null): FeedState[] {
  return ACTIVE_FEEDS.map((source) => ({
    source,
    ok: last?.feeds?.[source]?.ok ?? null,
    last_ok_at: last?.feeds?.[source]?.last_ok_at ?? null,
  }))
}

/** kv null (a script, a test): every feed reads as not yet loaded. */
export async function feedHealth(kv: KVNamespace | null): Promise<FeedState[]> {
  return feedStates(kv ? await kv.get<LastIngest>(LAST_INGEST_KEY, 'json').catch(() => null) : null)
}

/** upgrades: how many of the upgrades that clear the most computers (the Weekly 5, the Monthly 10) */
export async function sbomSummary(db: DB, tenantId: string | undefined, upgrades = 5) {
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const inTenant = tenantId ? sql`a.tenant_id = ${tenantId}` : sql`true`
  const pkgAlert = and(scope, eq(events.eventType, 'cve_detected'), isOpenEvent())
  const [work, top, cover] = await Promise.all([
    db.select({
        exploited: sql<number>`count(*) filter (where ${tierExpr} = 2)`,
        overdue: sql<number>`count(*) filter (where ${tierExpr} <= 3 and ${NOW_ISO} > ${dueAtExpr})`,
        open: sql<number>`count(*)`,
      }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId)).where(pkgAlert),
    db.select({
        pkg: sql<string>`${events.details}->>'package_name'`,
        to: sql<string | null>`${events.details}->>'fix_to'`,
        computers: sql<number>`count(DISTINCT ${events.assetId})`,
      }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(pkgAlert, sql`${events.details}->>'shape' = ${PACKAGE_SHAPE}`))
      .groupBy(sql`1`, sql`2`)
      .orderBy(sql`3 DESC`, sql`1`).limit(upgrades),
    // the computers the SBOM page lists: a host agent, an SBOM, or an open package alert
    sqlRows<{ computers: number; checked: number }>(db, sql`
      WITH comp AS (
        SELECT g.host_asset_id AS asset_id FROM agents g JOIN assets a ON a.asset_id = g.host_asset_id
          WHERE g.retired_at IS NULL AND g.kind = 'host' AND ${inTenant}
        UNION
        SELECT s.asset_id FROM sboms s JOIN assets a ON a.asset_id = s.asset_id WHERE ${inTenant}
        UNION
        SELECT e.asset_id FROM events e JOIN assets a ON a.asset_id = e.asset_id
          WHERE e.event_type = 'cve_detected' AND e.status IN ('open', 'in_progress') AND ${inTenant}
      )
      SELECT count(*) AS computers,
             count(*) FILTER (WHERE EXISTS (SELECT 1 FROM sboms s WHERE s.asset_id = comp.asset_id)) AS checked
      FROM comp`),
  ])
  const w = work[0]
  return {
    exploited: Number(w?.exploited ?? 0), overdue: Number(w?.overdue ?? 0), vulnerable: Number(w?.open ?? 0),
    top_upgrades: top.map((u) => ({ package: u.pkg, fix_to: u.to || null, computers: Number(u.computers) })),
    coverage: { checked: Number(cover[0]?.checked ?? 0), computers: Number(cover[0]?.computers ?? 0) },
  }
}

export async function threatIntelSummary(db: DB, kv: KVNamespace | null, tenantId: string | undefined) {
  const [rows, feeds] = await Promise.all([
    db.select({
        open: sql<number>`count(*)`,
        overdue: sql<number>`count(*) filter (where ${NOW_ISO} > ${dueAtExpr})`,
        unassigned: sql<number>`count(*) filter (where ${unownedCondition})`,
      }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(tenantId ? eq(assets.tenantId, tenantId) : undefined, eq(events.eventType, 'cti_match'), isOpenEvent())),
    feedHealth(kv),
  ])
  const r = rows[0]
  return { open: Number(r?.open ?? 0), overdue: Number(r?.overdue ?? 0), unassigned: Number(r?.unassigned ?? 0), feeds }
}

/** The Monthly's warning signs for the month [start, end): MyCERT advisories published, and threat-intel alerts on our
 *  devices closed (the new ones are services/reportPeriodFacts.ts changes.new_intel). */
export async function intelInWindow(db: DB, tenantId: string | undefined, start: string, end: string) {
  const [pub, closed] = await Promise.all([
    sqlRows<{ n: number }>(db, sql`SELECT count(*) AS n FROM ti_events te WHERE te.origin = ${MYCERT_ORIGIN} AND te.published_at >= ${start} AND te.published_at < ${end}`),
    db.select({ n: sql<number>`count(*)` }).from(events).innerJoin(assets, eq(events.assetId, assets.assetId))
      .where(and(tenantId ? eq(assets.tenantId, tenantId) : undefined, DIRECT_INTEL,
        sql`${events.status} IN ('resolved', 'false_positive', 'accepted_risk') AND ${events.resolvedAt} >= ${start} AND ${events.resolvedAt} < ${end}`)),
  ])
  return { mycert_published: Number(pub[0]?.n ?? 0), closed: Number(closed[0]?.n ?? 0) }
}
