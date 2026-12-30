// The cross-checks of lib/sourceChecks.ts in SQL (Inventory filters and the dashboard counts use the
// same fragments, so a count equals the list it opens), the records a device is linked to, the
// listed-only records, and the Retired but active alerts.
// Column names inside sub-selects are written out ("assets"."asset_id"): in a one-table select Drizzle
// renders ${assets.assetId} bare, which would bind to the sub-select's own table.
import { and, eq, isNull, sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { MAX_LIKE_PATTERN_BYTES, ciLike, descPg, escapeLike, inJson, isoShift, jsonChunks, jx, rawStatement } from '../db/d1Sql'
import { insertEvents, resolveEventsWithNotes, runStatements, type NewEvent } from './eventWrites'
import { assets, events, integrations, sourceRecords } from '../db/schema.d1'
import { OPEN_STATUSES } from '../lib/eventStatus'
import { inService } from '../lib/assetLifecycle'
import { CUSTOM_REGISTER_SQL } from '../lib/integrations/registry'
import {
  COMPUTER_TYPES, NOT_SEEN_DAYS, OUT_OF_SERVICE_STATUSES, REGISTER_DEVICE_TYPES, REGISTER_KINDS, RETIRED_STATUSES, SEEN_RECENT_DAYS,
  confirmedPercent, lastSeenOf, planRetiredAlert, type LinkedRecord, type SourceCheck,
} from '../lib/sourceChecks'

const list = (values: readonly string[]) => sql.raw(values.map((v) => `'${v}'`).join(', '))   // constants only
// Postgres GREATEST skips a NULL; SQLite's scalar max() returns NULL when any argument is NULL, so each side falls back to the other
const LAST_SEEN = sql.raw(`max(coalesce("assets"."last_scanned", "assets"."inventory_collected_at"), coalesce("assets"."inventory_collected_at", "assets"."last_scanned"))`)
// the day counts are constants (lib/sourceChecks.ts)
const SEEN_RECENT = isoShift(`-${SEEN_RECENT_DAYS} days`)
const NOT_SEEN_SINCE = isoShift(`-${NOT_SEEN_DAYS} days`)
// a record and its device share the organisation (integrationSync.ts writes both with the integration's tenant); naming
// tenant_id lets SQLite use idx_source_records_asset (tenant_id, asset_id) instead of scanning every record per device
const RECORD = (extra = '') => sql.raw(`EXISTS (SELECT 1 FROM source_records sr WHERE sr.tenant_id = "assets"."tenant_id" AND sr.asset_id = "assets"."asset_id" AND sr.removed_at IS NULL${extra})`)
const ACTIVE = ` AND COALESCE(sr.data->>'status', 'active') = 'active'`

/** A WHERE fragment on assets for one check. */
export function sourceCheckSql(check: SourceCheck): SQL {
  switch (check) {
    // seen by UMEagleEye AND listed by a tool (an asset a record only added is not confirmed yet)
    case 'confirmed':
      return sql`${RECORD()} AND ${LAST_SEEN} IS NOT NULL`
    // a tool lists it retired / lost, or the asset is marked out of service and was seen after the marking
    // (lib/sourceChecks.ts planRetiredAlert); not limited to assets in service: it is about the others
    case 'retired_active':
      return sql`(${RECORD(` AND sr.data->>'status' IN (${RETIRED_STATUSES.map((s) => `'${s}'`).join(', ')})`)}
          OR ("assets"."lifecycle" IN (${list(OUT_OF_SERVICE_STATUSES)})
              AND ${LAST_SEEN} > COALESCE("assets"."lifecycle_at", '')))
        AND ${LAST_SEEN} >= ${SEEN_RECENT}`
    // seen by a sensor (an asset only a person typed in is not shadow IT)
    case 'not_in_register':
      return sql`"assets"."device_type" IN (${list(REGISTER_DEVICE_TYPES)}) AND ${LAST_SEEN} IS NOT NULL AND NOT ${RECORD()}
        AND EXISTS (SELECT 1 FROM integrations i WHERE i.tenant_id = "assets"."tenant_id" AND i.enabled AND i.last_sync_ok
                    AND (i.kind IN (${list(REGISTER_KINDS)}) OR ${sql.raw(CUSTOM_REGISTER_SQL)}))`
    case 'no_agent':
      return sql`"assets"."device_type" IN (${list(COMPUTER_TYPES)}) AND "assets"."endpoint_inventory" IS NULL AND ${RECORD(ACTIVE)}`
    case 'not_seen':
      return sql`${RECORD(ACTIVE)} AND (${LAST_SEEN} IS NULL OR ${LAST_SEEN} < ${NOT_SEEN_SINCE})`
  }
}

// Listed only: records no asset matches, still in the tool. Of those, "not seen" = in use per the tool;
// "no agent" = in use and a computer.
// A tool's record is "matched" when it is tied to a device UMEagleEye has seen (an agent's inventory, a scan,
// listening or the network agent), and "listed only" while it is not: no asset at all, or an asset the
// record itself added to the inventory (D1) that no sensor has seen yet. When an agent or scan finds that
// device, its record becomes matched by itself. One definition for the Integrations page, its sync
// summary and the Inventory's Listed only view.
const SEEN_ASSET = sql.raw(`EXISTS (SELECT 1 FROM assets sa WHERE sa.asset_id = "source_records"."asset_id"
  AND (sa.last_scanned IS NOT NULL OR sa.inventory_collected_at IS NOT NULL))`)
export const RECORD_MATCHED = sql`${sourceRecords.removedAt} IS NULL AND ${SEEN_ASSET}`
export const RECORD_LISTED_ONLY = sql`${sourceRecords.removedAt} IS NULL AND NOT ${SEEN_ASSET}`
const LISTED = RECORD_LISTED_ONLY
const LISTED_ACTIVE = sql`COALESCE(${sourceRecords.data}->>'status', 'active') = 'active'`
const LISTED_COMPUTER = sql`${sourceRecords.data}->>'device_type' IN (${list(COMPUTER_TYPES)})`

export interface SourceSummary {
  integrations: number
  /** All assets, those a tool also lists, and the share (null without assets) */
  assets: number
  confirmed: number
  confirmed_percent: number | null
  checks: Record<Exclude<SourceCheck, 'confirmed'>, number>
  /** records no UMEagleEye sensor has seen; in_inventory: of those, the ones already added as assets */
  listed_only: { total: number; not_seen: number; no_agent: number; in_inventory: number }
}

const NO_TOOLS: SourceSummary = {
  integrations: 0, assets: 0, confirmed: 0, confirmed_percent: null,
  checks: { not_seen: 0, not_in_register: 0, retired_active: 0, no_agent: 0 },
  listed_only: { total: 0, not_seen: 0, no_agent: 0, in_inventory: 0 },
}

export async function sourceSummary(db: DB, tenantId: string | undefined): Promise<SourceSummary> {
  // Every Inventory and Dashboard load asks: a tenant with no tool connected costs one indexed lookup,
  // not a count over its assets (the pages hide the tool views when integrations is 0).
  const [connected] = await db.select({ n: sql<number>`count(*)` }).from(integrations)
    .where(tenantId ? eq(integrations.tenantId, tenantId) : undefined)
  if (!connected?.n) return NO_TOOLS
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const recScope = tenantId ? eq(sourceRecords.tenantId, tenantId) : undefined
  const [[a], [l], [i]] = await Promise.all([
    // Retired, lost and disposed assets leave every count except the check that is about them
    db.select({
      total: sql<number>`count(*) filter (where ${inService()})`,
      confirmed: sql<number>`count(*) filter (where ${inService()} and ${sourceCheckSql('confirmed')})`,
      not_seen: sql<number>`count(*) filter (where ${inService()} and ${sourceCheckSql('not_seen')})`,
      not_in_register: sql<number>`count(*) filter (where ${inService()} and ${sourceCheckSql('not_in_register')})`,
      retired_active: sql<number>`count(*) filter (where ${sourceCheckSql('retired_active')})`,
      no_agent: sql<number>`count(*) filter (where ${inService()} and ${sourceCheckSql('no_agent')})`,
    }).from(assets).where(scope),
    db.select({
      total: sql<number>`count(*)`,
      not_seen: sql<number>`count(*) filter (where ${LISTED_ACTIVE})`,
      no_agent: sql<number>`count(*) filter (where ${LISTED_ACTIVE} AND ${LISTED_COMPUTER})`,
      // already added to the inventory from their record (D1), "listed, not seen yet" in My Assets
      in_inventory: sql<number>`count(*) filter (where ${sourceRecords.assetId} IS NOT NULL)`,
    }).from(sourceRecords).where(and(LISTED, recScope)),
    db.select({ n: sql<number>`count(*)` }).from(integrations).where(tenantId ? eq(integrations.tenantId, tenantId) : undefined),
  ])
  return {
    integrations: i?.n ?? 0,
    assets: a?.total ?? 0,
    confirmed: a?.confirmed ?? 0,
    confirmed_percent: confirmedPercent(a?.confirmed ?? 0, a?.total ?? 0),
    checks: { not_seen: a?.not_seen ?? 0, not_in_register: a?.not_in_register ?? 0, retired_active: a?.retired_active ?? 0, no_agent: a?.no_agent ?? 0 },
    listed_only: { total: l?.total ?? 0, not_seen: l?.not_seen ?? 0, no_agent: l?.no_agent ?? 0, in_inventory: l?.in_inventory ?? 0 },
  }
}

/** The tools' records linked to these assets (current ones), for chips, the asset page and the alerts. */
export async function linkedRecords(db: DB, assetIds: string[]): Promise<Map<string, (LinkedRecord & { data: unknown; matchedBy: string | null; changedAt: Date })[]>> {
  const out = new Map<string, (LinkedRecord & { data: unknown; matchedBy: string | null; changedAt: Date })[]>()
  if (!assetIds.length) return out
  const rows = await db.select({
    assetId: sourceRecords.assetId, recordId: sourceRecords.recordId, externalId: sourceRecords.externalId, data: sourceRecords.data,
    matchedBy: sourceRecords.matchedBy, changedAt: sourceRecords.changedAt,
    integrationId: integrations.integrationId, integrationName: integrations.name, kind: integrations.kind,
  }).from(sourceRecords).innerJoin(integrations, eq(integrations.integrationId, sourceRecords.integrationId))
    .where(and(inJson(sourceRecords.assetId, assetIds), isNull(sourceRecords.removedAt)))
  for (const r of rows) {
    const d = (r.data ?? {}) as Record<string, unknown>
    const s = (k: string) => (typeof d[k] === 'string' ? d[k] as string : null)
    const item = {
      recordId: r.recordId, externalId: r.externalId, integrationId: r.integrationId, integrationName: r.integrationName, kind: r.kind,
      status: s('status'), statusLabel: s('status_label'), name: s('name'), assetTag: s('asset_tag'), owner: s('owner'), url: s('url'),
      data: r.data, matchedBy: r.matchedBy, changedAt: r.changedAt,
    }
    out.set(r.assetId!, [...(out.get(r.assetId!) ?? []), item])
  }
  return out
}

/** Chips for a page of the Inventory: per asset, the tools listing it. */
export async function sourceChips(db: DB, assetIds: string[]) {
  const linked = await linkedRecords(db, assetIds)
  return new Map([...linked].map(([id, recs]) => [id, recs.map((r) => ({
    integration_id: r.integrationId, name: r.integrationName, kind: r.kind, status: r.status, status_label: r.statusLabel,
  }))]))
}

/**
 * Listed only, filtered by what the tool says: `status` in_use (in service per the tool: the records worth
 * chasing) or not_in_use (stopped, in repair, retired, lost: not seeing them is expected), and `computers`
 * (servers and PCs only: candidates for the agent). Each count leaves out its own filter.
 */
export async function listedOnly(db: DB, tenantId: string | undefined, opts: {
  status?: 'in_use' | 'not_in_use'; computers?: boolean; search?: string; page: number; limit: number
}) {
  const conds = [LISTED, tenantId ? eq(sourceRecords.tenantId, tenantId) : undefined]
  if (opts.search) {
    // As ILIKE did: a typed _ or % is a wildcard. Over D1's 50-byte pattern limit the term is a literal instead (instr, never the walk).
    const raw = `%${opts.search}%`
    const like = Buffer.byteLength(raw, 'utf8') > MAX_LIKE_PATTERN_BYTES ? `%${escapeLike(opts.search)}%` : raw
    conds.push(sql`(${ciLike(sql`${sourceRecords.data}->>'name'`, like)} OR ${ciLike(sql`${sourceRecords.data}->>'serial'`, like)}
      OR ${ciLike(sql`${sourceRecords.data}->>'asset_tag'`, like)} OR ${ciLike(sql`${sourceRecords.data}->>'owner'`, like)}
      OR ${ciLike(sql`CAST(${sourceRecords.data} AS TEXT)`, like)})`)
  }
  const base = and(...conds)
  const statusCond = opts.status === 'in_use' ? LISTED_ACTIVE : opts.status === 'not_in_use' ? sql`NOT ${LISTED_ACTIVE}` : undefined
  const computerCond = opts.computers ? LISTED_COMPUTER : undefined
  const where = and(base, statusCond, computerCond)
  const [rows, [total], [byStatus], [computers]] = await Promise.all([
    db.select({
      record_id: sourceRecords.recordId, external_id: sourceRecords.externalId, data: sourceRecords.data,
      first_seen: sourceRecords.firstSeen, changed_at: sourceRecords.changedAt,
      integration_id: integrations.integrationId, integration_name: integrations.name, kind: integrations.kind,
      // set when the record already added its device to the inventory (D1)
      asset_id: sourceRecords.assetId,
    }).from(sourceRecords).innerJoin(integrations, eq(integrations.integrationId, sourceRecords.integrationId))
      .where(where).orderBy(integrations.name, sql`${sourceRecords.data}->>'name' ASC NULLS LAST`, sourceRecords.externalId)
      .limit(opts.limit).offset((opts.page - 1) * opts.limit),
    db.select({ n: sql<number>`count(*)` }).from(sourceRecords).where(where),
    db.select({
      all: sql<number>`count(*)`,
      in_use: sql<number>`count(*) filter (where ${LISTED_ACTIVE})`,
      not_in_use: sql<number>`count(*) filter (where NOT ${LISTED_ACTIVE})`,
    }).from(sourceRecords).where(and(base, computerCond)),
    db.select({ n: sql<number>`count(*)` }).from(sourceRecords).where(and(base, statusCond, LISTED_COMPUTER)),
  ])
  return {
    total: total?.n ?? 0, items: rows,
    counts: { ...(byStatus ?? { all: 0, in_use: 0, not_in_use: 0 }), computers: computers?.n ?? 0 },
  }
}

export interface RetiredAlertCounts { opened: number; updated: number; resolved: number; suppressed: number }

/** Open, update or resolve the Retired but active alerts of a tenant: after each sync, nightly for every
 *  tenant, and when a person changes an asset's status. */
export async function syncRetiredAlerts(db: DB, tenantId: string, now = new Date()): Promise<RetiredAlertCounts> {
  const counts: RetiredAlertCounts = { opened: 0, updated: 0, resolved: 0, suppressed: 0 }
  // Devices a tool lists as retired / lost, devices marked out of service and seen since, and devices with
  // an open alert of this kind
  const [flagged, marked, alerted] = await Promise.all([
    db.selectDistinct({ assetId: sourceRecords.assetId }).from(sourceRecords)
      .where(and(eq(sourceRecords.tenantId, tenantId), isNull(sourceRecords.removedAt),
        sql`${sourceRecords.assetId} IS NOT NULL AND ${sourceRecords.data}->>'status' IN (${list(RETIRED_STATUSES)})`)),
    db.select({ assetId: assets.assetId }).from(assets)
      .where(and(eq(assets.tenantId, tenantId), sql`${assets.lifecycle} IN (${list(OUT_OF_SERVICE_STATUSES)})
        AND ${LAST_SEEN} > COALESCE(${assets.lifecycleAt}, '')
        AND ${LAST_SEEN} >= ${SEEN_RECENT}`)),
    db.selectDistinct({ assetId: events.assetId }).from(events).innerJoin(assets, eq(assets.assetId, events.assetId))
      .where(and(eq(events.eventType, 'retired_active'), eq(assets.tenantId, tenantId), inJson(events.status, OPEN_STATUSES))),
  ])
  const ids = [...new Set([...flagged.map((r) => r.assetId!), ...marked.map((r) => r.assetId), ...alerted.map((r) => r.assetId)])]
  if (!ids.length) return counts
  const [seenRows, linked, alerts] = await Promise.all([
    db.select({
      assetId: assets.assetId, lastScanned: assets.lastScanned, inventoryAt: assets.inventoryCollectedAt,
      lifecycle: assets.lifecycle, lifecycleAt: assets.lifecycleAt, assetTag: assets.assetTag, owner: assets.owner,
    }).from(assets).where(inJson(assets.assetId, ids)),
    linkedRecords(db, ids),
    db.select({ eventId: events.eventId, assetId: events.assetId, status: events.status, details: events.details }).from(events)
      .where(and(eq(events.eventType, 'retired_active'), inJson(events.assetId, ids))).orderBy(descPg(events.updatedAt)),
  ])
  // One alert per asset at most, so the three kinds are independent. Each kind is written set-based (one statement per few hundred
  // rows, not per alert): a list that retires 20,000 seen devices must stay inside D1's 1,000 queries an invocation.
  const opens: NewEvent[] = []
  const updates: { id: string; details: string }[] = []
  const resolves: { id: string; note: string }[] = []
  for (const row of seenRows) {
    const mine = alerts.filter((a) => a.assetId === row.assetId)
    const open = mine.find((a) => OPEN_STATUSES.includes(a.status)) ?? null
    const plan = planRetiredAlert(linked.get(row.assetId) ?? [], lastSeenOf(row.lastScanned, row.inventoryAt), now, open, open ? null : mine[0] ?? null,
      { lifecycle: row.lifecycle, lifecycleAt: row.lifecycleAt, assetTag: row.assetTag, owner: row.owner })
    if (plan.kind === 'open') {
      opens.push({ assetId: row.assetId, eventType: 'retired_active', severity: 'high', details: plan.details, firstSeen: now, lastSeen: now })
      counts.opened++
    } else if (plan.kind === 'update') {
      updates.push({ id: plan.eventId, details: JSON.stringify(plan.details) })
      counts.updated++
    } else if (plan.kind === 'resolve') {
      resolves.push({ id: plan.eventId, note: plan.note })
      counts.resolved++
    } else if (plan.kind === 'suppressed') counts.suppressed++
  }
  const stamp = now.toISOString()
  const stmts = [
    ...insertEvents(db, opens),
    ...jsonChunks(updates).map((chunk) => rawStatement(db, sql`
      WITH v AS MATERIALIZED (SELECT ${jx('id')} AS id, ${jx('details')} AS details FROM json_each(${chunk}) j)
      UPDATE events SET details = v.details, last_seen = ${stamp}, updated_at = ${stamp} FROM v WHERE events.event_id = v.id`)),
    ...resolveEventsWithNotes(db, resolves, now),
  ]
  await runStatements(db, stmts)
  return counts
}
