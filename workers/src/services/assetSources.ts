// Writes "Seen by" (asset_sources, lib/assetSources.ts). One multi-row upsert per upload; an existing
// row's last_seen moves only when it is more than an hour old, so a passive upload every 5 minutes
// rewrites nothing (the database stays quiet).
import { and, eq, sql } from 'drizzle-orm'
import type { getDb } from '../db/client'
import { inJson, isoShiftFrom } from '../db/d1Sql'
import { agents, assetSources, integrations } from '../db/schema.d1'
import { dedupeSightings, SENSOR_KINDS, SOURCE_REFRESH_MS, type SourceSighting } from '../lib/assetSources'

type Db = ReturnType<typeof getDb>

/** The upsert statement for these sightings (for a db.batch), or null when there are none. The rows travel
 *  as ONE json parameter (a scan upload names hundreds of devices; D1 allows 100 parameters). */
export function sourcesStatement(db: Db, sightings: readonly SourceSighting[]) {
  const rows = dedupeSightings(sightings)
  if (rows.length === 0) return null
  const list = JSON.stringify(rows.map(r => ({ a: r.assetId, t: r.tenantId, k: r.kind, r: r.ref ?? '', at: r.at.toISOString() })))
  return db.insert(assetSources)
    .select(sql`SELECT json_extract(j.value, '$.a'), json_extract(j.value, '$.t'), json_extract(j.value, '$.k'), json_extract(j.value, '$.r'),
      json_extract(j.value, '$.at'), json_extract(j.value, '$.at') FROM json_each(${list}) j WHERE true`)
    .onConflictDoUpdate({
      target: [assetSources.assetId, assetSources.sourceKind, assetSources.sourceRef],
      set: { lastSeen: sql`excluded.last_seen` },
      setWhere: sql`${assetSources.lastSeen} < ${isoShiftFrom(sql`excluded.last_seen`, `-${SOURCE_REFRESH_MS / 1000} seconds`)}`,
    })
}

export interface SeenBy { kind: string; ref: string; name: string | null; firstSeen: string; lastSeen: string }

/** "Seen by" of these assets (one query), with the agent's or connection's name. Sensors first, then
 *  what the organisation told us; within each, the most recent first. */
export async function seenByOf(db: Db, assetIds: readonly string[]): Promise<Map<string, SeenBy[]>> {
  const out = new Map<string, SeenBy[]>()
  if (assetIds.length === 0) return out
  const rows = await db.select({
    assetId: assetSources.assetId, kind: assetSources.sourceKind, ref: assetSources.sourceRef,
    firstSeen: assetSources.firstSeen, lastSeen: assetSources.lastSeen,
    name: sql<string | null>`COALESCE(${agents.name}, ${integrations.name})`,
  }).from(assetSources)
    .leftJoin(agents, and(eq(assetSources.sourceKind, 'agent'), sql`${agents.agentId} = ${assetSources.sourceRef}`))
    .leftJoin(integrations, and(inJson(assetSources.sourceKind, ['integration', 'spreadsheet']), sql`${integrations.integrationId} = ${assetSources.sourceRef}`))
    .where(inJson(assetSources.assetId, [...assetIds]))
  const sensor = (k: string) => ((SENSOR_KINDS as readonly string[]).includes(k) ? 0 : 1)
  for (const r of rows) {
    const list = out.get(r.assetId) ?? []
    list.push({ kind: r.kind, ref: r.ref, name: r.name, firstSeen: new Date(r.firstSeen).toISOString(), lastSeen: new Date(r.lastSeen).toISOString() })
    out.set(r.assetId, list)
  }
  for (const list of out.values()) list.sort((a, b) => sensor(a.kind) - sensor(b.kind) || b.lastSeen.localeCompare(a.lastSeen))
  return out
}

/** Records sightings now (outside a batch). Never fails the caller: "Seen by" is a display aid. */
export async function recordSources(db: Db, sightings: readonly SourceSighting[]): Promise<void> {
  const st = sourcesStatement(db, sightings)
  if (!st) return
  try { await st } catch (err) { console.error('asset_sources write failed:', err) }
}
