// Set-based writes of a scan upload's planned operations (lib/ingest-plan.ts), for POST /scans/ingest on D1.
// Every statement of a db.batch counts toward D1's 1000 queries per Worker invocation, and an upload of 4,096 new devices
// plans about 12,000 operations. The rows of each kind travel as JSON parameters (d1Sql jsonChunks) and are written with
// INSERT ... SELECT json_each / UPDATE ... FROM, so a few hundred devices cost a handful of statements.
//
// The planned operations are in the order one host at a time needs; grouped by kind they run in this order:
//   new devices, then the addresses that end (not those added in the same group), the addresses that move on, the new
//   addresses, the addresses added in the same group that end, the device updates (last write of a device wins, as when they
//   ran one after the other), the alerts.
// All of it goes in one db.batch, so a chunk that hits a unique violation (two uploads racing for one address) is rolled back whole.
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { inJson, jsonChunks, jx, rawStatement } from '../db/d1Sql'
import { assetAddresses, events } from '../db/schema.d1'
import type { IngestOp } from '../lib/ingest-plan'
import { insertEvents } from './eventWrites'

type Statement = ReturnType<typeof rawStatement>

const iso = (v: unknown): string | null => (v instanceof Date ? v.toISOString() : v == null ? null : String(v))
const jsonText = (v: unknown): string | null => (v == null ? null : JSON.stringify(v))
const flag = (v: unknown): number | null => (v == null ? null : v ? 1 : 0)

/** The statements that write these planned operations. */
export function ingestStatements(db: DB, ops: IngestOp[], now: Date): Statement[] {
  const out: Statement[] = []
  const nowIso = now.toISOString()

  const newAssets: Record<string, unknown>[] = []
  const newAddresses: Record<string, unknown>[] = []
  const newAddressIds = new Set<string>()
  const endEarly = new Set<string>()
  const endLate = new Set<string>()
  const addressUpdates = new Map<string, Record<string, unknown>>()
  const assetUpdates = new Map<string, Record<string, unknown>>()
  const alerts: Parameters<typeof insertEvents>[1] = []

  for (const op of ops) {
    if (op.k === 'insertAddress') newAddressIds.add(String(op.values.addressId))
  }
  for (const op of ops) {
    switch (op.k) {
      case 'insertAsset': {
        const v = op.values
        newAssets.push({
          assetId: v.assetId, tenantId: v.tenantId ?? null, ipAddress: v.ipAddress ?? null, hostname: v.hostname ?? null,
          macAddress: v.macAddress ?? null, hostKey: v.hostKey ?? null, hardwareVendor: v.hardwareVendor ?? null,
          deviceType: v.deviceType, deviceTypeSource: v.deviceTypeSource, deviceTypeHint: jsonText(v.deviceTypeHint),
          osInfo: jsonText(v.osInfo), isInternetFacing: flag(v.isInternetFacing) ?? 0, criticalityScore: v.criticalityScore,
          criticalityModel: v.criticalityModel, baselineState: jsonText(v.baselineState), source: v.source,
          inMyAssets: flag(v.inMyAssets) ?? 0, lastScanned: iso(v.lastScanned), createdAt: iso(v.createdAt), updatedAt: iso(v.updatedAt),
        })
        break
      }
      case 'insertAddress': {
        const v = op.values
        newAddresses.push({
          addressId: v.addressId, assetId: v.assetId, tenantId: v.tenantId ?? null, networkKey: v.networkKey ?? null,
          ipAddress: v.ipAddress, macAddress: v.macAddress ?? null, firstSeen: iso(v.firstSeen), lastSeen: iso(v.lastSeen),
        })
        break
      }
      case 'endAddress':
        ;(newAddressIds.has(op.addressId) ? endLate : endEarly).add(op.addressId)
        break
      case 'updateAddress':
        addressUpdates.set(op.addressId, { ...(addressUpdates.get(op.addressId) ?? {}), ...op.set })
        break
      case 'updateAsset':
        assetUpdates.set(op.assetId, { ...(assetUpdates.get(op.assetId) ?? {}), ...op.set })
        break
      case 'insertEvent': {
        const v = op.values
        alerts.push({ assetId: String(v.assetId), eventType: v.eventType as typeof events.$inferInsert['eventType'], severity: String(v.severity), details: v.details, firstSeen: now, lastSeen: now })
        break
      }
    }
  }

  for (const chunk of jsonChunks(newAssets)) {
    out.push(rawStatement(db, sql`
      INSERT INTO assets (asset_id, tenant_id, ip_address, hostname, mac_address, host_key, hardware_vendor, device_type, device_type_source,
        device_type_hint, os_info, is_internet_facing, criticality_score, criticality_model, baseline_state, source, in_my_assets,
        last_scanned, created_at, updated_at)
      SELECT ${jx('assetId')}, ${jx('tenantId')}, ${jx('ipAddress')}, ${jx('hostname')}, ${jx('macAddress')}, ${jx('hostKey')},
        ${jx('hardwareVendor')}, ${jx('deviceType')}, ${jx('deviceTypeSource')}, ${jx('deviceTypeHint')}, ${jx('osInfo')},
        ${jx('isInternetFacing')}, ${jx('criticalityScore')}, ${jx('criticalityModel')}, ${jx('baselineState')}, ${jx('source')},
        ${jx('inMyAssets')}, ${jx('lastScanned')}, ${jx('createdAt')}, ${jx('updatedAt')}
      FROM json_each(${chunk}) j`))
  }
  if (endEarly.size) {
    const ids = [...endEarly]
    for (let i = 0; i < ids.length; i += 5000) {
      out.push(rawStatement(db, sql`UPDATE asset_addresses SET ended_at = ${nowIso} WHERE ${inJson(assetAddresses.addressId, ids.slice(i, i + 5000))}`))
    }
  }
  const addressRows = [...addressUpdates].map(([addressId, s]) => ({ addressId, lastSeen: iso(s.lastSeen), macAddress: s.macAddress ?? null, networkKey: s.networkKey ?? null }))
  for (const chunk of jsonChunks(addressRows)) {
    out.push(rawStatement(db, sql`
      WITH j AS MATERIALIZED (SELECT ${jx('addressId')} AS id, ${jx('lastSeen')} AS last_seen, ${jx('macAddress')} AS mac, ${jx('networkKey')} AS net FROM json_each(${chunk}) j)
      UPDATE asset_addresses SET last_seen = j.last_seen, mac_address = j.mac, network_key = j.net
      FROM j WHERE asset_addresses.address_id = j.id`))
  }
  for (const chunk of jsonChunks(newAddresses)) {
    out.push(rawStatement(db, sql`
      INSERT INTO asset_addresses (address_id, asset_id, tenant_id, network_key, ip_address, mac_address, first_seen, last_seen)
      SELECT ${jx('addressId')}, ${jx('assetId')}, ${jx('tenantId')}, ${jx('networkKey')}, ${jx('ipAddress')}, ${jx('macAddress')},
        ${jx('firstSeen')}, ${jx('lastSeen')}
      FROM json_each(${chunk}) j`))
  }
  if (endLate.size) {
    out.push(rawStatement(db, sql`UPDATE asset_addresses SET ended_at = ${nowIso} WHERE ${inJson(assetAddresses.addressId, [...endLate])}`))
  }
  // The optional columns (the address and MAC of a computer with an agent are left alone; the baseline only changes when the plan says)
  // travel with a flag. MATERIALIZED: without table statistics the planner may drive from an index on the
  // table and scan json_each once per row of it; materialized, it drives from the JSON rows and finds each row by its key.
  const updateRows = [...assetUpdates].map(([assetId, s]) => ({
    assetId, setAddress: 'ipAddress' in s ? 1 : 0, ipAddress: s.ipAddress ?? null, macAddress: s.macAddress ?? null,
    setBaseline: 'baselineState' in s ? 1 : 0, baselineState: jsonText(s.baselineState),
    hostname: s.hostname ?? null, hostKey: s.hostKey ?? null, hardwareVendor: s.hardwareVendor ?? null, osInfo: jsonText(s.osInfo),
    deviceType: s.deviceType, deviceTypeSource: s.deviceTypeSource, deviceTypeHint: jsonText(s.deviceTypeHint),
    isInternetFacing: flag(s.isInternetFacing) ?? 0, criticalityScore: s.criticalityScore, criticalityModel: s.criticalityModel,
    source: s.source, lastScanned: iso(s.lastScanned), updatedAt: iso(s.updatedAt),
  }))
  for (const chunk of jsonChunks(updateRows)) {
    out.push(rawStatement(db, sql`
      WITH j AS MATERIALIZED (SELECT ${jx('assetId')} AS id, ${jx('setAddress')} AS set_address, ${jx('ipAddress')} AS ip, ${jx('macAddress')} AS mac,
        ${jx('setBaseline')} AS set_baseline, ${jx('baselineState')} AS baseline, ${jx('hostname')} AS hostname, ${jx('hostKey')} AS host_key,
        ${jx('hardwareVendor')} AS vendor, ${jx('osInfo')} AS os_info, ${jx('deviceType')} AS device_type, ${jx('deviceTypeSource')} AS type_source,
        ${jx('deviceTypeHint')} AS type_hint, ${jx('isInternetFacing')} AS exposed, ${jx('criticalityScore')} AS score,
        ${jx('criticalityModel')} AS model, ${jx('source')} AS source, ${jx('lastScanned')} AS last_scanned, ${jx('updatedAt')} AS updated_at
        FROM json_each(${chunk}) j)
      UPDATE assets SET
        ip_address = CASE WHEN j.set_address = 1 THEN j.ip ELSE assets.ip_address END,
        mac_address = CASE WHEN j.set_address = 1 THEN j.mac ELSE assets.mac_address END,
        baseline_state = CASE WHEN j.set_baseline = 1 THEN j.baseline ELSE assets.baseline_state END,
        hostname = j.hostname, host_key = j.host_key, hardware_vendor = j.vendor, os_info = j.os_info, device_type = j.device_type,
        device_type_source = j.type_source, device_type_hint = j.type_hint, is_internet_facing = j.exposed, criticality_score = j.score,
        criticality_model = j.model, source = j.source, last_scanned = j.last_scanned, updated_at = j.updated_at
      FROM j WHERE assets.asset_id = j.id`))
  }
  out.push(...insertEvents(db, alerts))
  return out
}
