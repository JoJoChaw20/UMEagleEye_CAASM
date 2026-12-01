// One sync of one integration: fetch every record the tool lists now, compare with what is stored,
// write only the differences, and link each record to the asset it is (lib/sourceMatch.ts).
//   new record            → inserted
//   changed / re-matched  → updated (data, hash, changed_at; asset_id, matched_by)
//   gone from the tool    → removed_at set; deleted 30 days later
//   back in the tool      → removed_at cleared
// An unchanged record is not written at all, so a quiet nightly sync costs reads only.
import { and, eq, inArray, isNotNull, isNull, lt, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import type { Env } from '../types'
import { assetIdentifiers, assets, integrations, sourceRecords } from '../db/schema'
import { AZURE_AUDIENCE, signAssertion, tenantSubject } from '../lib/oidcIssuer'
import { openSecret } from '../lib/secretBox'
import { addToIndex, emptyIndex, matchRecord, type MatchIndex } from '../lib/sourceMatch'
import { fetchAzure, type AzureSettings } from '../lib/integrations/azure'
import { fetchSnipe, type SnipeSettings } from '../lib/integrations/snipeit'
import type { FetchResult, SourceRecord } from '../lib/integrations/types'
import { syncRetiredAlerts, type RetiredAlertCounts } from './sourceChecks'
import { recordSources } from './assetSources'

export const REMOVED_KEEP_DAYS = 30
const LOCK_SECONDS = 300

type IntegrationRow = typeof integrations.$inferSelect

/** The tool's records now (no database writes). */
export async function fetchRecords(env: Env, row: IntegrationRow, limit?: number): Promise<FetchResult> {
  try {
    if (row.kind === 'azure') {
      if (!env.OIDC_ISSUER || !env.OIDC_SIGNING_KEY) return { ok: false, error: 'Azure integrations are not set up on this server (token issuer missing)' }
      const assertion = await signAssertion({
        keyJson: env.OIDC_SIGNING_KEY, issuer: env.OIDC_ISSUER, subject: tenantSubject(row.tenantId), audience: AZURE_AUDIENCE,
      })
      return await fetchAzure(row.settings as AzureSettings, assertion, limit)
    }
    if (row.kind === 'snipeit') {
      if (!row.secret) return { ok: false, error: 'No API token stored' }
      return await fetchSnipe(row.settings as SnipeSettings, await openSecret(row.secret, env.INTEGRATION_KEY), limit)
    }
    return { ok: false, error: `Unknown integration kind ${row.kind}` }
  } catch (err) {
    return { ok: false, error: String(err instanceof Error ? err.message : err).slice(0, 300) }
  }
}

/** Every strong key of the tenant's assets: agent identifiers (hardware UUID, serial, MACs), the serial in
 *  an inventory sent before serials were kept as identifiers, scan-seen MACs. */
export async function loadMatchIndex(db: DB, tenantId: string): Promise<MatchIndex> {
  const index = emptyIndex()
  const ids = await db.select({ assetId: assetIdentifiers.assetId, kind: assetIdentifiers.kind, value: assetIdentifiers.value })
    .from(assetIdentifiers)
    .where(and(eq(assetIdentifiers.tenantId, tenantId), inArray(assetIdentifiers.kind, ['hardware_uuid', 'serial', 'mac'])))
  for (const r of ids) addToIndex(index, r.kind as 'hardware_uuid' | 'serial' | 'mac', r.value, r.assetId)
  const rows = await db.select({
    assetId: assets.assetId, mac: assets.macAddress, serialNumber: assets.serialNumber,
    serial: sql<string | null>`${assets.endpointInventory} #>> '{identity,serial_number}'`,
  }).from(assets).where(eq(assets.tenantId, tenantId))
  for (const r of rows) {
    if (r.mac) addToIndex(index, 'mac', r.mac, r.assetId)
    if (r.serial) addToIndex(index, 'serial', r.serial, r.assetId)
    if (r.serialNumber) addToIndex(index, 'serial', r.serialNumber, r.assetId)   // a person's or register's
  }
  return index
}

async function sha256(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('')
}

/** Same record, same text: lists sorted so a tool returning them in another order is not a change. */
const canonical = (r: SourceRecord): SourceRecord => ({ ...r, macs: [...r.macs].sort(), ips: [...r.ips].sort() })

export interface SyncSummary {
  ok: boolean; error?: string; records: number; matched: number; added: number; changed: number; removed: number; purged: number
  alerts?: RetiredAlertCounts
}

export async function syncIntegration(env: Env, db: DB, integrationId: string): Promise<SyncSummary> {
  const empty = { records: 0, matched: 0, added: 0, changed: 0, removed: 0, purged: 0 }
  const [row] = await db.select().from(integrations).where(eq(integrations.integrationId, integrationId)).limit(1)
  if (!row) return { ok: false, error: 'Integration not found', ...empty }
  const lockKey = `integration-sync:${integrationId}`
  if (await env.KV_CACHE.get(lockKey)) return { ok: false, error: 'A sync of this integration is already running', ...empty }
  await env.KV_CACHE.put(lockKey, '1', { expirationTtl: LOCK_SECONDS })
  try {
    const fetched = await fetchRecords(env, row)
    const now = new Date()
    if (!fetched.ok) {
      await db.update(integrations).set({ lastSyncAt: now, lastSyncOk: false, lastError: fetched.error, updatedAt: now })
        .where(eq(integrations.integrationId, integrationId))
      return { ok: false, error: fetched.error, ...empty }
    }

    const records = new Map<string, SourceRecord>()
    for (const r of fetched.records) if (!records.has(r.external_id)) records.set(r.external_id, canonical(r))
    const index = await loadMatchIndex(db, row.tenantId)
    const stored = await db.select({
      recordId: sourceRecords.recordId, externalId: sourceRecords.externalId, hash: sourceRecords.hash,
      assetId: sourceRecords.assetId, matchedBy: sourceRecords.matchedBy, removedAt: sourceRecords.removedAt,
    }).from(sourceRecords).where(eq(sourceRecords.integrationId, integrationId))
    const byExternal = new Map(stored.map((s) => [s.externalId, s]))

    const inserts: (typeof sourceRecords.$inferInsert)[] = []
    const updates: { recordId: string; set: Partial<typeof sourceRecords.$inferInsert> }[] = []
    let matched = 0, changed = 0
    for (const [externalId, rec] of records) {
      const hash = await sha256(JSON.stringify(rec))
      const m = matchRecord(rec, index)
      if (m) matched++
      const old = byExternal.get(externalId)
      if (!old) {
        inserts.push({ integrationId, tenantId: row.tenantId, externalId, data: rec, hash, assetId: m?.assetId ?? null, matchedBy: m?.matchedBy ?? null })
        continue
      }
      const set: Partial<typeof sourceRecords.$inferInsert> = {}
      if (old.hash !== hash) { set.data = rec; set.hash = hash; set.changedAt = now; changed++ }
      if ((old.assetId ?? null) !== (m?.assetId ?? null) || (old.matchedBy ?? null) !== (m?.matchedBy ?? null)) {
        set.assetId = m?.assetId ?? null; set.matchedBy = m?.matchedBy ?? null
      }
      if (old.removedAt) set.removedAt = null
      if (Object.keys(set).length) updates.push({ recordId: old.recordId, set })
    }
    const goneIds = stored.filter((s) => !s.removedAt && !records.has(s.externalId)).map((s) => s.recordId)

    for (let i = 0; i < inserts.length; i += 200) await db.insert(sourceRecords).values(inserts.slice(i, i + 200))
    for (let i = 0; i < updates.length; i += 50) {
      const chunk = updates.slice(i, i + 50).map((u) => db.update(sourceRecords).set(u.set).where(eq(sourceRecords.recordId, u.recordId)))
      await db.batch(chunk as [typeof chunk[number], ...typeof chunk])
    }
    for (let i = 0; i < goneIds.length; i += 500) {
      await db.update(sourceRecords).set({ removedAt: now }).where(inArray(sourceRecords.recordId, goneIds.slice(i, i + 500)))
    }
    const cutoff = new Date(now.getTime() - REMOVED_KEEP_DAYS * 86400_000)
    const purged = await db.delete(sourceRecords)
      .where(and(eq(sourceRecords.integrationId, integrationId), isNotNull(sourceRecords.removedAt), lt(sourceRecords.removedAt, cutoff)))
      .returning({ id: sourceRecords.recordId })

    // "Seen by": the tool lists these assets (a listing, not a sighting: Last seen does not move)
    const listed = [...new Set([...records.keys()].map((ext) => matchRecord(records.get(ext)!, index)?.assetId).filter((id): id is string => !!id))]
    for (let i = 0; i < listed.length; i += 500) {
      await recordSources(db, listed.slice(i, i + 500).map((assetId) => ({ assetId, tenantId: row.tenantId, kind: 'integration', ref: integrationId, at: now })))
    }

    const counts = { records: records.size, matched, added: inserts.length, changed, removed: goneIds.length }
    await db.update(integrations).set({ lastSyncAt: now, lastSyncOk: true, lastError: null, lastCounts: counts, updatedAt: now })
      .where(eq(integrations.integrationId, integrationId))
    // A record now says retired / lost (or no longer does): the device's alert follows at once.
    const alerts = await syncRetiredAlerts(db, row.tenantId, now)
    return { ok: true, ...counts, purged: purged.length, alerts }
  } finally {
    await env.KV_CACHE.delete(lockKey).catch(() => {})
  }
}

/** The nightly step: every enabled integration, one after another. */
export async function syncAllIntegrations(env: Env, db: DB): Promise<{ synced: number; failed: number }> {
  const rows = await db.select({ id: integrations.integrationId }).from(integrations).where(eq(integrations.enabled, true))
  let synced = 0, failed = 0
  for (const r of rows) {
    const s = await syncIntegration(env, db, r.id)
    if (s.ok) synced++; else failed++
  }
  return { synced, failed }
}

/** Records of one integration that no longer match anything because their asset was deleted keep a NULL
 *  asset_id (FK set null); they are re-matched on the next sync. Kept here for the list query's filters. */
export const recordState = {
  matched: and(isNull(sourceRecords.removedAt), isNotNull(sourceRecords.assetId)),
  unmatched: and(isNull(sourceRecords.removedAt), isNull(sourceRecords.assetId)),
  removed: isNotNull(sourceRecords.removedAt),
}
