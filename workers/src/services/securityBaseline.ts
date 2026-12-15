import { and, eq, isNotNull, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { descPg, inJson, jsonChunks, jx, rawStatement } from '../db/d1Sql'
import { insertEvents, refreshEvents, resolveEvents, resolveEventsWithNotes, runStatements, type EventRefresh, type NewEvent } from './eventWrites'
import { assets, events, tenants } from '../db/schema.d1'
import { OPEN_STATUSES } from '../lib/eventStatus'
import { baselineColumns, DEFAULT_TARGET, planBaselineAlert, type StoredBaseline } from '../lib/baseline'
import { isTrimmed } from '../lib/valueSize'
import { sameJson } from '../lib/rescore'
import { RMIT_GROUPS, rmitOf, type RmitGroup } from '../lib/rmitMap'
import { inService } from '../lib/assetLifecycle'

// Security baseline (lib/baseline.ts), aligned with BNM RMiT (lib/rmitMap.ts): the score is stored on each computer from its inventory
// (routes/agents.ts), and one security_baseline alert is kept per computer under its tenant's target.
// The alerts follow the stored scores: after an inventory (that computer), after the target changes
// (the whole tenant), and nightly (refreshTenantBaselines: "OS still supported" depends on the date,
// and a rule change applies without new agent runs).

// computers whose alerts are read at a time (their ids travel as one JSON parameter)
const CHUNK = 1000

export async function tenantTarget(db: DB, tenantId: string): Promise<number> {
  const [t] = await db.select({ target: tenants.securityBaselineTarget }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
  return t?.target ?? DEFAULT_TARGET
}

export interface BaselineAlertCounts { opened: number; updated: number; resolved: number; suppressed: number }

/** Open, update or resolve the Below baseline alerts of a tenant's computers (all, or `assetIds`). */
export async function syncBaselineAlerts(db: DB, tenantId: string, assetIds?: string[], now = new Date()): Promise<BaselineAlertCounts> {
  const counts: BaselineAlertCounts = { opened: 0, updated: 0, resolved: 0, suppressed: 0 }
  const target = await tenantTarget(db, tenantId)
  const scope = assetIds?.length ? inJson(assets.assetId, assetIds) : undefined
  const rows = await db.select({ assetId: assets.assetId, stored: assets.securityBaseline })
    .from(assets)
    .where(and(eq(assets.tenantId, tenantId), isNotNull(assets.securityBaseline), scope))
  // The writes are set-based (services/eventWrites.ts): D1 counts every statement of a batch toward its 1000 queries per
  // invocation, and a tenant-wide run (target change, nightly) touches one alert per computer.
  const fresh: NewEvent[] = []
  const refreshed: EventRefresh[] = []
  const merged: string[] = []
  const resolved: { id: string; note: string }[] = []   // each alert with its own note (it names the computer's percent)
  for (let i = 0; i < rows.length; i += CHUNK) {
    const slice = rows.slice(i, i + CHUNK)
    const alerts = await db.select({ eventId: events.eventId, assetId: events.assetId, status: events.status, details: events.details })
      .from(events)
      .where(and(eq(events.eventType, 'security_baseline'), inJson(events.assetId, slice.map(r => r.assetId))))
      .orderBy(descPg(events.updatedAt))
    const byAsset = new Map<string, typeof alerts>()
    for (const a of alerts) byAsset.set(a.assetId, [...(byAsset.get(a.assetId) ?? []), a])
    for (const row of slice) {
      const mine = byAsset.get(row.assetId) ?? []
      const open = mine.filter(a => OPEN_STATUSES.includes(a.status))
      if (open.length > 1) merged.push(...open.slice(1).map(a => a.eventId))   // two open copies (assets merged): keep the newest
      const plan = planBaselineAlert(row.stored as StoredBaseline | null, target, open[0] ?? null, open.length ? null : mine[0] ?? null)
      if (plan.kind === 'open') {
        fresh.push({ assetId: row.assetId, eventType: 'security_baseline', severity: plan.severity, details: plan.details, firstSeen: now, lastSeen: now })
        counts.opened++
      } else if (plan.kind === 'update') {
        refreshed.push({ eventId: plan.eventId, severity: plan.severity, details: plan.details, lastSeen: now })
        counts.updated++
      } else if (plan.kind === 'resolve') {
        resolved.push({ id: plan.eventId, note: plan.note })
        counts.resolved++
      } else if (plan.kind === 'suppressed') {
        counts.suppressed++
      }
    }
  }
  const stmts: unknown[] = []
  if (merged.length) stmts.push(...resolveEvents(db, merged, 'Merged into an identical open alert on the same asset', now))
  if (resolved.length) stmts.push(...resolveEventsWithNotes(db, resolved, now))
  if (refreshed.length) stmts.push(...refreshEvents(db, refreshed, now))
  if (fresh.length) stmts.push(...insertEvents(db, fresh))
  await runStatements(db, stmts)
  return counts
}

export interface BaselineSummary {
  /** The tenant's target; null across tenants (superadmin without a tenant: each uses its own). */
  target: number | null
  /** Computers with a baseline result, and those with enough readable checks to be scored. */
  computers: number
  assessed: number
  at_target: number
  /** All passed checks / all judged checks of the assessed computers (one bad server is not averaged away). */
  percent: number | null
  by_os: Record<string, { assessed: number; at_target: number; percent: number | null }>
  /** Per RMiT requirement (lib/rmitMap.ts), across the assessed computers: passed / judged checks, in group order */
  by_group: { group: RmitGroup; title: string; paras: string; passed: number; judged: number; percent: number | null }[]
  lowest: { asset_id: string; hostname: string | null; os: string; percent: number; target: number }[]
}

/** The organisation's figure for the dashboard and reports. */
export async function baselineSummary(db: DB, tenantId: string | undefined): Promise<BaselineSummary> {
  const rows = await db.select({
    assetId: assets.assetId, hostname: assets.hostname, stored: assets.securityBaseline, target: tenants.securityBaselineTarget,
  }).from(assets)
    .innerJoin(tenants, eq(tenants.tenantId, assets.tenantId))
    .where(and(isNotNull(assets.securityBaseline), tenantId ? eq(assets.tenantId, tenantId) : undefined, inService()))
  const pct = (p: number, j: number) => (j ? Math.floor((1000 * p) / j) / 10 : null)
  const scored = rows.map(r => ({ ...r, b: r.stored as StoredBaseline })).filter(r => r.b?.assessed && r.b.percent != null)
  const byOs: BaselineSummary['by_os'] = {}
  for (const os of new Set(scored.map(r => r.b.os))) {
    const mine = scored.filter(r => r.b.os === os)
    byOs[os] = {
      assessed: mine.length, at_target: mine.filter(r => r.b.percent! >= r.target).length,
      percent: pct(mine.reduce((n, r) => n + r.b.passed, 0), mine.reduce((n, r) => n + r.b.judged, 0)),
    }
  }
  // The stored results keep {id, state} per check; the group comes from the map, so a mapping change applies at once
  const groups = new Map<RmitGroup, { passed: number; judged: number }>()
  for (const r of scored) {
    for (const c of r.b.checks ?? []) {
      if (c.state !== 'pass' && c.state !== 'fail') continue
      const g = groups.get(rmitOf(c.id).group) ?? { passed: 0, judged: 0 }
      g.judged++
      if (c.state === 'pass') g.passed++
      groups.set(rmitOf(c.id).group, g)
    }
  }
  const byGroup = (Object.keys(RMIT_GROUPS) as RmitGroup[]).filter(g => groups.has(g)).map(g => ({
    group: g, title: RMIT_GROUPS[g].title, paras: RMIT_GROUPS[g].paras,
    passed: groups.get(g)!.passed, judged: groups.get(g)!.judged, percent: pct(groups.get(g)!.passed, groups.get(g)!.judged),
  }))
  return {
    target: tenantId ? rows[0]?.target ?? await tenantTarget(db, tenantId) : null,
    computers: rows.length,
    assessed: scored.length,
    at_target: scored.filter(r => r.b.percent! >= r.target).length,
    percent: pct(scored.reduce((n, r) => n + r.b.passed, 0), scored.reduce((n, r) => n + r.b.judged, 0)),
    by_os: byOs,
    by_group: byGroup,
    lowest: scored.sort((a, b) => a.b.percent! - b.b.percent!).slice(0, 5)
      .map(r => ({ asset_id: r.assetId, hostname: r.hostname, os: r.b.os, percent: r.b.percent!, target: r.target })),
  }
}

/** Nightly: re-judge every computer's stored inventory (dates, rule changes), then its alerts. */
export async function refreshTenantBaselines(db: DB, tenantId: string, now = new Date()): Promise<{ changed: number } & BaselineAlertCounts> {
  const rows = await db.select({
    assetId: assets.assetId, inventory: assets.endpointInventory, collectedAt: assets.inventoryCollectedAt, stored: assets.securityBaseline,
  }).from(assets).where(and(eq(assets.tenantId, tenantId), isNotNull(assets.endpointInventory)))
  // The changed scores in set-based UPDATE ... FROM statements (one JSON parameter per 500 computers).
  const changed: { id: string; pct: number | null; baseline: string | null; at: string | null }[] = []
  for (const r of rows) {
    // lists were cut to fit when it was stored (the score came from the whole inventory): never judge the cut one, keep the score and its alert as they are
    if (isTrimmed(r.inventory)) continue
    const cols = baselineColumns(r.inventory, r.collectedAt, now)
    if (!sameJson(cols.securityBaseline, r.stored ?? null)) {
      changed.push({
        id: r.assetId, pct: cols.securityBaselinePercent === null ? null : Number(cols.securityBaselinePercent),
        baseline: cols.securityBaseline ? JSON.stringify(cols.securityBaseline) : null,
        at: cols.securityBaselineAt ? cols.securityBaselineAt.toISOString() : null,
      })
    }
  }
  await runStatements(db, jsonChunks(changed).map((chunk) => rawStatement(db, sql`
    WITH v AS MATERIALIZED (SELECT ${jx('id')} AS id, ${jx('pct')} AS pct, ${jx('baseline')} AS baseline, ${jx('at')} AS at FROM json_each(${chunk}) j)
    UPDATE assets SET security_baseline_percent = v.pct, security_baseline = v.baseline, security_baseline_at = v.at
    FROM v
    WHERE assets.asset_id = v.id`)))
  return { changed: changed.length, ...(await syncBaselineAlerts(db, tenantId, undefined, now)) }
}
