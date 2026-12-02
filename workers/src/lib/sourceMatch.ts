// Which asset an integration's record is: PURE (no DB). Strong keys only, in this order:
//   1. hardware UUID (SMBIOS UUID, or the Azure VM id, which is the same value seen from inside), byte-order
//      independent (lib/machineIdentity.ts normalizeHardwareUuid);
//   2. serial number, with firmware placeholders ("To be filled by O.E.M.", "0") ignored;
//   3. asset tag (the organisation's own number for the device, any case);
//   4. physical MAC (random / locally administered and shared virtual MACs ignored);
//   5. cloud MAC (locally administered, only for a cloud connector's record: an agent on that instance).
// A key that points at two or more assets matches nothing (ambiguous). A hostname never matches on
// its own. The keys and their cleaning are the shared standard (lib/identityEvidence.ts). Tested in
// sourceMatch.test.ts and identityEvidence.test.ts.
import { classifyMac } from './identity'
import { normalizeHardwareUuid } from './machineIdentity'
import { EVIDENCE, identityConflict, mayOverride, normalizeAssetTag, normalizeSerial } from './identityEvidence'
import type { SourceRecord } from './integrations/types'

export { normalizeSerial }

// 'ip': only for a spreadsheet (a person's list often has nothing else), weak, and only when exactly one
// device holds that address now (MatchIndex.ip, built for an upload only)
export type MatchKey = 'hardware_uuid' | 'serial' | 'asset_tag' | 'mac' | 'cloud_mac' | 'ip'

export function recordMacs(macs: readonly string[]): string[] {
  const out = new Set<string>()
  for (const m of macs) {
    const { mac, macClass } = classifyMac(m)
    if (mac && macClass === 'global') out.add(mac)
  }
  return [...out]
}

/** Locally administered MACs only (the opposite of recordMacs). */
export function localMacs(macs: readonly string[]): string[] {
  const out = new Set<string>()
  for (const m of macs) {
    const { mac, macClass } = classifyMac(m)
    if (mac && macClass === 'local') out.add(mac)
  }
  return [...out]
}

/** Asset ids by key value, built from the tenant's assets (services/integrationSync.ts), and each
 *  asset's own strong keys for the conflict check. */
export interface MatchIndex {
  hardware_uuid: Map<string, Set<string>>
  serial: Map<string, Set<string>>
  asset_tag: Map<string, Set<string>>
  mac: Map<string, Set<string>>
  /** locally administered MACs; matched only for a cloud connector's records */
  cloud_mac: Map<string, Set<string>>
  /** current addresses; empty unless the caller matches by IP (a spreadsheet upload) */
  ip: Map<string, Set<string>>
  strong: Map<string, { hardwareUuids: string[]; serials: string[] }>
}

export const emptyIndex = (): MatchIndex => ({ hardware_uuid: new Map(), serial: new Map(), asset_tag: new Map(), mac: new Map(), cloud_mac: new Map(), ip: new Map(), strong: new Map() })

export function addToIndex(index: MatchIndex, key: MatchKey, rawValue: unknown, assetId: string): void {
  const value = key === 'hardware_uuid' ? normalizeHardwareUuid(rawValue)
    : key === 'serial' ? normalizeSerial(rawValue)
    : key === 'asset_tag' ? normalizeAssetTag(rawValue)
    : key === 'ip' ? (typeof rawValue === 'string' && rawValue.trim() ? rawValue.trim() : null)
    : key === 'cloud_mac' ? localMacs([String(rawValue ?? '')])[0] ?? null
    : recordMacs([String(rawValue ?? '')])[0] ?? null
  if (!value) return
  const map = index[key]
  const set = map.get(value) ?? new Set<string>()
  set.add(assetId)
  map.set(value, set)
  if (key === 'hardware_uuid' || key === 'serial') {
    const s = index.strong.get(assetId) ?? { hardwareUuids: [], serials: [] }
    const list = key === 'hardware_uuid' ? s.hardwareUuids : s.serials
    if (!list.includes(value)) list.push(value)
    index.strong.set(assetId, s)
  }
}

export interface MatchResult { assetId: string; matchedBy: MatchKey }

/** The asset this record is: the first key, in order, that points to exactly one asset whose own
 *  strong keys do not contradict the record's (lib/identityEvidence.ts: a register laptop with
 *  another serial is another laptop, even if a dock's MAC says otherwise). */
export function matchRecord(record: SourceRecord, index: MatchIndex, opts: { cloud?: boolean } = {}): MatchResult | null {
  const hw = normalizeHardwareUuid(record.hardware_uuid)
  const serial = normalizeSerial(record.serial)
  const mine = { hardwareUuids: hw ? [hw] : [], serials: serial ? [serial] : [] }
  const one = (key: MatchKey, values: (string | null)[]): MatchResult | null => {
    const ids = new Set<string>()
    for (const v of values) for (const id of (v ? index[key].get(v) : undefined) ?? []) ids.add(id)
    if (ids.size !== 1) return null
    const assetId = [...ids][0]!
    const conflict = identityConflict(mine, index.strong.get(assetId) ?? {})
    return mayOverride(conflict, EVIDENCE[key].strength) ? { assetId, matchedBy: key } : null
  }
  return one('hardware_uuid', [hw])
    ?? one('serial', [serial])
    ?? one('asset_tag', [normalizeAssetTag(record.asset_tag)])
    ?? one('mac', recordMacs(record.macs))
    ?? (opts.cloud ? one('cloud_mac', localMacs(record.macs)) : null)
    // a row that names a MAC no asset has is another device at that address, not the one holding it now
    ?? (index.ip.size && !recordMacs(record.macs).length ? one('ip', record.ips) : null)
}
