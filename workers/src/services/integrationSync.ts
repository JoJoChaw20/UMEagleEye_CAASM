// One sync of one integration: fetch every record the tool lists now, compare with what is stored,
// write only the differences, and link each record to the asset it is (lib/sourceMatch.ts).
//   new record            → inserted
//   changed / re-matched  → updated (data, hash, changed_at; asset_id, matched_by)
//   gone from the tool    → removed_at set; deleted 30 days later
//   back in the tool      → removed_at cleared
// An unchanged record is not written at all, so a quiet nightly sync costs reads only.
import { and, eq, isNotNull, isNull, lt, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { inJson, jsonChunks, jx, rawStatement } from '../db/d1Sql'
import type { Env } from '../types'
import { assetAddresses, assetIdentifiers, assets, integrations, sourceRecords } from '../db/schema.d1'
import { connectorOf, fieldSourceOf } from '../lib/integrations/registry'
import { AZURE_AUDIENCE, signAssertion, tenantSubject } from '../lib/oidcIssuer'
import { openSecret } from '../lib/secretBox'
import { addToIndex, emptyIndex, matchRecord, type MatchIndex } from '../lib/sourceMatch'
import { fetchAzure, findAzure, type AzureSettings } from '../lib/integrations/azure'
import { findInstances, readInstances } from '../lib/integrations/awsClient'
import { accountOf, regionsToRead, type AwsSettings } from '../lib/integrations/aws'
import { awsCredentials } from './awsRegions'
import { fetchSnipe, findSnipe, type SnipeSettings } from '../lib/integrations/snipeit'
import { fetchCustom, type CustomSettings } from '../lib/integrations/custom'
import { regionOrder, type LiveQuery } from '../lib/integrations/liveQuery'
import type { FetchResult, SourceRecord } from '../lib/integrations/types'
import { RECORD_LISTED_ONLY, RECORD_MATCHED, syncRetiredAlerts, type RetiredAlertCounts } from './sourceChecks'
import { recordSources } from './assetSources'
import { closeOutOfServiceAlerts } from './alertHygiene'
import { listedAsset, makesAsset, recordUpdate, type AssetKnown, type ListedAssetPlan } from '../lib/listedAssets'
import { inServiceValue } from '../lib/assetLifecycle'
import { ACTIVE_MODEL, scoreAsset } from '../lib/rescore'

export const REMOVED_KEEP_DAYS = 30
const LOCK_SECONDS = 300

export type IntegrationRow = typeof integrations.$inferSelect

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
    if (row.kind === 'aws') {
      const settings = row.settings as AwsSettings
      // person-chosen regions, else the ones the region search found (found_regions: [] = none have servers)
      const regions = regionsToRead(settings)
      if (!regions) return { ok: false, error: 'Run Test to find the regions with servers' }
      const a = await awsCredentials(env, row)
      if (!a.ok) return a
      if (!regions.length) return { ok: true, records: [] }
      const r = await readInstances(a.creds, accountOf(settings.role_arn), regions, limit)
      return r.ok ? { ok: true, records: r.records, skippedRegions: r.skipped } : r
    }
    if (row.kind === 'snipeit') {
      if (!row.secret) return { ok: false, error: 'No API token stored' }
      return await fetchSnipe(row.settings as SnipeSettings, await openSecret(row.secret, env.INTEGRATION_KEY), limit)
    }
    if (row.kind === 'custom') {
      if (!row.secret) return { ok: false, error: 'No key stored' }
      return await fetchCustom(row.settings as unknown as CustomSettings, await openSecret(row.secret, env.INTEGRATION_KEY), limit)
    }
    if (connectorOf(row.kind)?.uploaded) return { ok: false, error: 'A spreadsheet has nothing to sign in to: upload a new version of the file to update it' }
    return { ok: false, error: `Unknown integration kind ${row.kind}` }
  } catch (err) {
    return { ok: false, error: String(err instanceof Error ? err.message : err).slice(0, 300) }
  }
}

/** ONE resource from the tool now (no database writes): sign-in exactly as fetchRecords, then a targeted
 *  lookup (lib/integrations/liveQuery.ts). AWS reads at most 4 regions, the hint first; the regions it did
 *  not or could not read are returned as unchecked. An uploaded list has nothing to ask: no fetch. */
export async function findRecords(env: Env, row: IntegrationRow, q: LiveQuery, regionHint: string | null): Promise<FetchResult & { unchecked?: string[] }> {
  try {
    if (row.kind === 'azure') {
      if (!env.OIDC_ISSUER || !env.OIDC_SIGNING_KEY) return { ok: false, error: 'Azure integrations are not set up on this server (token issuer missing)' }
      const assertion = await signAssertion({
        keyJson: env.OIDC_SIGNING_KEY, issuer: env.OIDC_ISSUER, subject: tenantSubject(row.tenantId), audience: AZURE_AUDIENCE,
      })
      return await findAzure(row.settings as AzureSettings, assertion, q)
    }
    if (row.kind === 'aws') {
      const settings = row.settings as AwsSettings
      const regions = regionsToRead(settings)
      if (!regions) return { ok: false, error: 'Run Test to find the regions with servers' }
      const a = await awsCredentials(env, row)
      if (!a.ok) return a
      if (!regions.length) return { ok: true, records: [] }
      const { read, unchecked } = regionOrder(regions, regionHint)
      const r = await findInstances(a.creds, accountOf(settings.role_arn), read, q)
      return r.ok ? { ok: true, records: r.records, unchecked: [...r.unchecked, ...unchecked] } : r
    }
    if (row.kind === 'snipeit') {
      if (!row.secret) return { ok: false, error: 'No API token stored' }
      return await findSnipe(row.settings as SnipeSettings, await openSecret(row.secret, env.INTEGRATION_KEY), q)
    }
    // an arbitrary API has no search UMEagleEye knows: its devices are in the inventory after a sync instead
    if (row.kind === 'custom') return { ok: false, error: 'A custom API cannot be searched live: look in the Inventory (its devices are there after a sync)' }
    if (connectorOf(row.kind)?.uploaded) return { ok: false, error: 'A spreadsheet is not read live: its rows are the uploaded file' }
    return { ok: false, error: `Unknown integration kind ${row.kind}` }
  } catch (err) {
    return { ok: false, error: String(err instanceof Error ? err.message : err).slice(0, 300) }
  }
}

/** Records to mark removed: not listed now, not already removed, and not in a region the sync could not read
 *  (access denied there says nothing about its instances). */
export function goneRecordIds(stored: { recordId: string; externalId: string; removedAt: Date | null; region: string | null }[],
  present: Set<string>, skippedRegions: string[]): string[] {
  const skipped = new Set(skippedRegions)
  return stored.filter((s) => !s.removedAt && !present.has(s.externalId) && !(s.region && skipped.has(s.region))).map((s) => s.recordId)
}

/** Every strong key of the tenant's assets: agent identifiers (hardware UUID, serial, MACs), the serial in
 *  an inventory sent before serials were kept as identifiers, scan-seen MACs. */
export async function loadMatchIndex(db: DB, tenantId: string): Promise<MatchIndex> {
  const index = emptyIndex()
  const ids = await db.select({ assetId: assetIdentifiers.assetId, kind: assetIdentifiers.kind, value: assetIdentifiers.value })
    .from(assetIdentifiers)
    .where(and(eq(assetIdentifiers.tenantId, tenantId), inJson(assetIdentifiers.kind, ['hardware_uuid', 'serial', 'mac', 'cloud_mac'])))
  for (const r of ids) addToIndex(index, r.kind as 'hardware_uuid' | 'serial' | 'mac' | 'cloud_mac', r.value, r.assetId)
  const rows = await db.select({
    assetId: assets.assetId, mac: assets.macAddress, serialNumber: assets.serialNumber, assetTag: assets.assetTag,
    serial: sql<string | null>`CAST(${assets.endpointInventory} ->> '$.identity.serial_number' AS TEXT)`,
  }).from(assets).where(eq(assets.tenantId, tenantId))
  for (const r of rows) {
    if (r.mac) addToIndex(index, 'mac', r.mac, r.assetId)
    if (r.serial) addToIndex(index, 'serial', r.serial, r.assetId)
    if (r.serialNumber) addToIndex(index, 'serial', r.serialNumber, r.assetId)   // a person's or register's
    if (r.assetTag) addToIndex(index, 'asset_tag', r.assetTag, r.assetId)       // the organisation's own number
  }
  return index
}

/** At most this many assets made by one sync (the rest follow at the next one), so a first sync of a
 *  large register stays inside one Worker run. */
const MAX_CREATE = 5000

/** Fills what the organisation knows on the assets records matched (lib/listedAssets.ts recordUpdate):
 *  only changed fields are written, never over a person's value. An asset the register now calls retired
 *  or lost leaves the counts, and its open alerts close (Retired but active follows in the same sync). */
async function enrichLinkedAssets(db: DB, kind: string, linked: { assetId: string; rec: SourceRecord }[], now: Date): Promise<number> {
  if (!linked.length) return 0
  const ids = [...new Set(linked.map((l) => l.assetId))]
  const byId = new Map<string, AssetKnown>()
  for (let i = 0; i < ids.length; i += 1000) {
    const rows = await db.select({
      assetId: assets.assetId, owner: assets.owner, location: assets.location, assetTag: assets.assetTag,
      serialNumber: assets.serialNumber, model: assets.model, lifecycle: assets.lifecycle, fieldOrigin: assets.fieldOrigin,
      department: assets.department, tags: assets.tags,
    }).from(assets).where(inJson(assets.assetId, ids.slice(i, i + 1000)))
    for (const r of rows) byId.set(r.assetId, { ...r, tags: r.tags as string[] | null })
  }
  // One merged change per asset (a second record of the same asset in this sync compares with what the first set), written
  // set-based: each field travels with a flag saying whether this asset changes it.
  const merged = new Map<string, { set: Record<string, unknown>; origin: Record<string, unknown> }>()
  const outOfService: string[] = []
  let updates = 0
  for (const { assetId, rec } of linked) {
    const a = byId.get(assetId)
    if (!a) continue
    const u = recordUpdate(rec, kind, a, now)
    if (!Object.keys(u.set).length) continue
    updates++
    const m = merged.get(assetId) ?? { set: {}, origin: {} }
    merged.set(assetId, { set: { ...m.set, ...u.set }, origin: { ...m.origin, ...u.origin } })
    byId.set(assetId, { ...a, ...(u.set as Partial<AssetKnown>), fieldOrigin: { ...(a.fieldOrigin as object), ...u.origin } })
    if (typeof u.set.lifecycle === 'string' && !inServiceValue(u.set.lifecycle)) outOfService.push(assetId)
  }
  const FIELDS = ['owner', 'location', 'assetTag', 'serialNumber', 'model', 'department', 'lifecycle'] as const
  const nowIso = now.toISOString()
  const rows = [...merged].map(([assetId, m]) => {
    const row: Record<string, unknown> = { id: assetId, origin: JSON.stringify(m.origin), sTags: 'tags' in m.set ? 1 : 0, tags: JSON.stringify(m.set.tags ?? []),
      sLifecycleAt: 'lifecycleAt' in m.set ? 1 : 0 }
    for (const f of FIELDS) { row[`s_${f}`] = f in m.set ? 1 : 0; row[f] = (m.set[f] as string | null | undefined) ?? null }
    return row
  })
  const stmts = jsonChunks(rows).map((chunk) => rawStatement(db, sql`
    WITH v AS MATERIALIZED (SELECT ${jx('id')} AS id, ${jx('origin')} AS origin, ${jx('sTags')} AS s_tags, ${jx('tags')} AS tags, ${jx('sLifecycleAt')} AS s_lifecycle_at,
      ${jx('s_owner')} AS s_owner, ${jx('owner')} AS owner, ${jx('s_location')} AS s_location, ${jx('location')} AS location,
      ${jx('s_assetTag')} AS s_asset_tag, ${jx('assetTag')} AS asset_tag, ${jx('s_serialNumber')} AS s_serial, ${jx('serialNumber')} AS serial,
      ${jx('s_model')} AS s_model, ${jx('model')} AS model, ${jx('s_department')} AS s_department, ${jx('department')} AS department,
      ${jx('s_lifecycle')} AS s_lifecycle, ${jx('lifecycle')} AS lifecycle
      FROM json_each(${chunk}) j)
    UPDATE assets SET
      owner = CASE WHEN v.s_owner = 1 THEN v.owner ELSE assets.owner END,
      location = CASE WHEN v.s_location = 1 THEN v.location ELSE assets.location END,
      asset_tag = CASE WHEN v.s_asset_tag = 1 THEN v.asset_tag ELSE assets.asset_tag END,
      serial_number = CASE WHEN v.s_serial = 1 THEN v.serial ELSE assets.serial_number END,
      model = CASE WHEN v.s_model = 1 THEN v.model ELSE assets.model END,
      department = CASE WHEN v.s_department = 1 THEN v.department ELSE assets.department END,
      tags = CASE WHEN v.s_tags = 1 THEN v.tags ELSE assets.tags END,
      lifecycle = CASE WHEN v.s_lifecycle = 1 THEN v.lifecycle ELSE assets.lifecycle END,
      lifecycle_at = CASE WHEN v.s_lifecycle_at = 1 THEN ${nowIso} ELSE assets.lifecycle_at END,
      field_origin = json_patch(assets.field_origin, v.origin),
      updated_at = ${nowIso}
    FROM v WHERE assets.asset_id = v.id`))
  for (let i = 0; i < stmts.length; i += 50) await db.batch(stmts.slice(i, i + 50) as unknown as Parameters<typeof db.batch>[0])
  if (outOfService.length) await closeOutOfServiceAlerts(db, { assetIds: outOfService })
  return updates
}

async function sha256(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('')
}

/** Same record, same text: lists sorted so a tool returning them in another order is not a change. */
const canonical = (r: SourceRecord): SourceRecord => ({ ...r, macs: [...r.macs].sort(), ips: [...r.ips].sort() })

export interface SyncSummary {
  ok: boolean; error?: string; records: number; matched: number; added: number; changed: number; removed: number; purged: number
  /** assets this sync made from records nothing matched (D1), and matched assets it filled in */
  assets_created?: number; assets_updated?: number
  /** a preview's rows tied to an asset no sensor has seen yet (one added before from this list) */
  listed_matched?: number
  alerts?: RetiredAlertCounts
  warnings?: string[]
}

/**
 * One sync. A connected tool's records are fetched from its API; a spreadsheet's come from the file just
 * uploaded (`opts.records`). With `opts.dryRun` nothing is written: the summary says what applying would do
 * (the spreadsheet's preview: new, changed, removed, devices it would add).
 */
export async function syncIntegration(env: Env, db: DB, integrationId: string,
  opts: { records?: SourceRecord[]; dryRun?: boolean } = {}): Promise<SyncSummary> {
  const empty = { records: 0, matched: 0, added: 0, changed: 0, removed: 0, purged: 0 }
  const [row] = await db.select().from(integrations).where(eq(integrations.integrationId, integrationId)).limit(1)
  if (!row) return { ok: false, error: 'Integration not found', ...empty }
  const uploaded = connectorOf(row.kind)?.uploaded ?? false
  const cloud = connectorOf(row.kind)?.category === 'cloud'
  if (uploaded && !opts.records) return { ok: false, error: 'A spreadsheet is updated by uploading a new version of the file', ...empty }
  const lockKey = `integration-sync:${integrationId}`
  if (!opts.dryRun) {
    if (await env.KV_CACHE.get(lockKey)) return { ok: false, error: 'A sync of this integration is already running', ...empty }
    await env.KV_CACHE.put(lockKey, '1', { expirationTtl: LOCK_SECONDS })
  }
  try {
    const fetched: FetchResult = opts.records ? { ok: true, records: opts.records } : await fetchRecords(env, row)
    const now = new Date()
    if (!fetched.ok) {
      await db.update(integrations).set({ lastSyncAt: now, lastSyncOk: false, lastError: fetched.error, updatedAt: now })
        .where(eq(integrations.integrationId, integrationId))
      return { ok: false, error: fetched.error, ...empty }
    }

    const records = new Map<string, SourceRecord>()
    for (const r of fetched.records) if (!records.has(r.external_id)) records.set(r.external_id, canonical(r))
    const index = await loadMatchIndex(db, row.tenantId)
    // A spreadsheet often has nothing but a name and an IP: its rows may also match the one device that
    // holds that address now (weak, lib/sourceMatch.ts)
    if (uploaded) {
      const held = await db.select({ ip: assetAddresses.ipAddress, assetId: assetAddresses.assetId }).from(assetAddresses)
        .where(and(eq(assetAddresses.tenantId, row.tenantId), isNull(assetAddresses.endedAt)))
      for (const h of held) addToIndex(index, 'ip', h.ip, h.assetId)
    }
    const stored = await db.select({
      recordId: sourceRecords.recordId, externalId: sourceRecords.externalId, hash: sourceRecords.hash,
      assetId: sourceRecords.assetId, matchedBy: sourceRecords.matchedBy, removedAt: sourceRecords.removedAt,
      region: sql<string | null>`${sourceRecords.data} ->> '$.cloud.region'`,
    }).from(sourceRecords).where(eq(sourceRecords.integrationId, integrationId))
    const byExternal = new Map(stored.map((s) => [s.externalId, s]))

    const inserts: (typeof sourceRecords.$inferInsert)[] = []
    const updates: { recordId: string; set: Partial<typeof sourceRecords.$inferInsert> }[] = []
    // D1 (lib/listedAssets.ts): a record nothing matches becomes an asset, "listed, not seen yet". Its
    // keys go into the index at once, so a second record of the same device in this sync joins it.
    const created: { assetId: string; plan: ListedAssetPlan }[] = []
    const linked: { assetId: string; rec: SourceRecord }[] = []   // matched an existing asset
    const listedIds = new Set<string>()
    let changed = 0
    for (const [externalId, rec] of records) {
      const hash = await sha256(JSON.stringify(rec))
      const old = byExternal.get(externalId)
      let m: { assetId: string; matchedBy: string } | null = matchRecord(rec, index, { cloud })
      // Nothing matches by its keys, but the record already points at an asset (one it added, or one its
      // keys matched before): it stays with it. Without this, a record with no strong key (a row with a
      // name only) would add the same device again at every sync.
      if (!m && old?.assetId) m = { assetId: old.assetId, matchedBy: old.matchedBy ?? 'created' }
      if (!m && row.createAssets && makesAsset(rec) && created.length < MAX_CREATE) {
        const assetId = crypto.randomUUID()
        const plan = listedAsset(rec, row.kind, now)
        for (const i of plan.identifiers) addToIndex(index, i.kind, i.value, assetId)
        if (plan.values.assetTag) addToIndex(index, 'asset_tag', plan.values.assetTag, assetId)
        created.push({ assetId, plan })
        m = { assetId, matchedBy: 'created' }
      }
      if (m) {
        listedIds.add(m.assetId)
        if (m.matchedBy !== 'created' || old) linked.push({ assetId: m.assetId, rec })
      }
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
    // a partial read (a custom API stopped at its page cap) says nothing about the records it did not reach
    const goneIds = fetched.partial ? [] : goneRecordIds(stored, new Set(records.keys()), fetched.skippedRegions ?? [])
    // The preview of an upload: what applying would do, nothing written
    if (opts.dryRun) {
      // "matched" as applying will count it (RECORD_MATCHED): tied to a device UMEagleEye has seen
      const ids = [...new Set(linked.map((l) => l.assetId))]
      const seen = new Set<string>()
      for (let i = 0; i < ids.length; i += 1000) {
        const rows = await db.select({ id: assets.assetId }).from(assets).where(and(inJson(assets.assetId, ids.slice(i, i + 1000)),
          sql`(${assets.lastScanned} IS NOT NULL OR ${assets.inventoryCollectedAt} IS NOT NULL)`))
        for (const r of rows) seen.add(r.id)
      }
      return { ok: true, records: records.size, matched: linked.filter((l) => seen.has(l.assetId)).length, added: inserts.length, changed,
        removed: goneIds.length, purged: 0, assets_created: created.length, assets_updated: 0, listed_matched: linked.filter((l) => !seen.has(l.assetId)).length }
    }

    // The assets records made, before the records point at them. Rows travel as JSON (one parameter and one query per
    // chunk of up to 500: D1 allows 100 parameters a statement and 1,000 queries an invocation).
    const model = ACTIVE_MODEL
    const nowIso = now.toISOString()
    const assetRows = created.map(({ assetId, plan: { values: v } }) => ({
      assetId, hostname: v.hostname, macAddress: v.macAddress, hardwareVendor: v.hardwareVendor, deviceType: v.deviceType, owner: v.owner,
      serialNumber: v.serialNumber, model: v.model, assetTag: v.assetTag, location: v.location, department: v.department,
      tags: JSON.stringify(v.tags), lifecycle: v.lifecycle, fieldOrigin: JSON.stringify(v.fieldOrigin),
      criticalityScore: scoreAsset({ deviceType: v.deviceType, deviceTypeSource: 'auto', isInternetFacing: false, hostname: v.hostname, owner: v.owner, osInfo: {} }, model),
    }))
    const identifierRows = created.flatMap(({ assetId, plan }) => plan.identifiers.map((i) => ({ assetId, kind: i.kind, value: i.value })))
    const assetStmts = [
      ...jsonChunks(assetRows).map((chunk) => rawStatement(db, sql`
        INSERT INTO assets (asset_id, tenant_id, ip_address, hostname, mac_address, hardware_vendor, device_type, owner, serial_number, model, asset_tag,
          location, department, tags, lifecycle, field_origin, device_type_source, source, in_my_assets, criticality_score, criticality_model,
          lifecycle_at, created_at, updated_at)
        SELECT ${jx('assetId')}, ${row.tenantId}, NULL, ${jx('hostname')}, ${jx('macAddress')}, ${jx('hardwareVendor')}, ${jx('deviceType')}, ${jx('owner')},
          ${jx('serialNumber')}, ${jx('model')}, ${jx('assetTag')}, ${jx('location')}, ${jx('department')}, ${jx('tags')}, ${jx('lifecycle')},
          ${jx('fieldOrigin')}, 'auto', 'manual', 1, ${jx('criticalityScore')}, ${model}, ${nowIso}, ${nowIso}, ${nowIso}
        FROM json_each(${chunk}) j`)),
      ...jsonChunks(identifierRows).map((chunk) => rawStatement(db, sql`
        INSERT INTO asset_identifiers (asset_id, tenant_id, kind, value, source, first_seen, last_seen)
        SELECT ${jx('assetId')}, ${row.tenantId}, ${jx('kind')}, ${jx('value')}, 'integration', ${nowIso}, ${nowIso}
        FROM json_each(${chunk}) j WHERE true ON CONFLICT DO NOTHING`)),
    ]
    for (let i = 0; i < assetStmts.length; i += 50) await db.batch(assetStmts.slice(i, i + 50) as unknown as Parameters<typeof db.batch>[0])
    // On the assets records matched: what the organisation knows, by the trust order (lib/fieldTrust.ts)
    const enriched = await enrichLinkedAssets(db, row.kind, linked, now)

    const recordStmts = [
      ...jsonChunks(inserts.map((r) => ({ externalId: r.externalId, data: JSON.stringify(r.data), hash: r.hash, assetId: r.assetId ?? null, matchedBy: r.matchedBy ?? null }))).map((chunk) =>
        rawStatement(db, sql`
          INSERT INTO source_records (integration_id, tenant_id, external_id, data, hash, asset_id, matched_by)
          SELECT ${integrationId}, ${row.tenantId}, ${jx('externalId')}, ${jx('data')}, ${jx('hash')}, ${jx('assetId')}, ${jx('matchedBy')}
          FROM json_each(${chunk}) j`)),
      // changed fields travel with a flag; the rest of the row stays as it is
      ...jsonChunks(updates.map(({ recordId, set }) => ({
        id: recordId, sData: 'data' in set ? 1 : 0, data: 'data' in set ? JSON.stringify(set.data) : null, hash: set.hash ?? null,
        sAsset: 'assetId' in set ? 1 : 0, assetId: set.assetId ?? null, matchedBy: set.matchedBy ?? null, sRemoved: 'removedAt' in set ? 1 : 0,
      }))).map((chunk) => rawStatement(db, sql`
        WITH v AS MATERIALIZED (SELECT ${jx('id')} AS id, ${jx('sData')} AS s_data, ${jx('data')} AS data, ${jx('hash')} AS hash,
          ${jx('sAsset')} AS s_asset, ${jx('assetId')} AS asset_id, ${jx('matchedBy')} AS matched_by, ${jx('sRemoved')} AS s_removed
          FROM json_each(${chunk}) j)
        UPDATE source_records SET
          data = CASE WHEN v.s_data = 1 THEN v.data ELSE source_records.data END,
          hash = CASE WHEN v.s_data = 1 THEN v.hash ELSE source_records.hash END,
          changed_at = CASE WHEN v.s_data = 1 THEN ${nowIso} ELSE source_records.changed_at END,
          asset_id = CASE WHEN v.s_asset = 1 THEN v.asset_id ELSE source_records.asset_id END,
          matched_by = CASE WHEN v.s_asset = 1 THEN v.matched_by ELSE source_records.matched_by END,
          removed_at = CASE WHEN v.s_removed = 1 THEN NULL ELSE source_records.removed_at END
        FROM v WHERE source_records.record_id = v.id`)),
    ]
    for (let i = 0; i < recordStmts.length; i += 50) await db.batch(recordStmts.slice(i, i + 50) as unknown as Parameters<typeof db.batch>[0])
    for (let i = 0; i < goneIds.length; i += 2000) {
      await db.update(sourceRecords).set({ removedAt: now }).where(inJson(sourceRecords.recordId, goneIds.slice(i, i + 2000)))
    }
    const cutoff = new Date(now.getTime() - REMOVED_KEEP_DAYS * 86400_000)
    const purged = await db.delete(sourceRecords)
      .where(and(eq(sourceRecords.integrationId, integrationId), isNotNull(sourceRecords.removedAt), lt(sourceRecords.removedAt, cutoff)))
      .returning({ id: sourceRecords.recordId })

    // "Seen by": the tool lists these assets (a listing, not a sighting: Last seen does not move)
    const listed = [...listedIds]
    for (let i = 0; i < listed.length; i += 500) {
      await recordSources(db, listed.slice(i, i + 500).map((assetId) => ({ assetId, tenantId: row.tenantId, kind: fieldSourceOf(row.kind), ref: integrationId, at: now })))
    }

    // "matched" as the page counts it: tied to a device UMEagleEye has seen (an asset a record only added
    // to the inventory is listed only until a sensor sees it)
    const [seen] = await db.select({ n: sql<number>`count(*)` }).from(sourceRecords)
      .where(and(eq(sourceRecords.integrationId, integrationId), RECORD_MATCHED))
    const warnings = [...(fetched.skippedRegions ?? []).map((r) => `Skipped ${r}: access denied`), ...(fetched.notes ?? [])]
    const counts = { records: records.size, matched: seen?.n ?? 0, added: inserts.length, changed, removed: goneIds.length, assets_created: created.length, assets_updated: enriched,
      ...(warnings.length ? { warnings } : {}) }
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
  const rows = await db.select({ id: integrations.integrationId, kind: integrations.kind }).from(integrations).where(eq(integrations.enabled, true))
  let synced = 0, failed = 0
  for (const r of rows) {
    if (connectorOf(r.kind)?.uploaded) continue   // a spreadsheet changes when a new version is uploaded
    const s = await syncIntegration(env, db, r.id)
    if (s.ok) synced++; else failed++
  }
  return { synced, failed }
}

/** The list query's filters (services/sourceChecks.ts): matched = tied to a device UMEagleEye has seen;
 *  unmatched ("Listed only") = not seen yet, whether or not the record added it to the inventory. Records
 *  whose asset was deleted keep a NULL asset_id (FK set null) and are re-matched on the next sync. */
export const recordState = {
  matched: RECORD_MATCHED,
  unmatched: RECORD_LISTED_ONLY,
  removed: isNotNull(sourceRecords.removedAt),
}
