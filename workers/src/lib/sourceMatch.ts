// Which asset an integration's record is: PURE (no DB). Strong keys only, in this order:
//   1. hardware UUID (SMBIOS UUID, or the Azure VM id, which is the same value seen from inside), byte-order
//      independent (lib/machineIdentity.ts normalizeHardwareUuid);
//   2. serial number, with firmware placeholders ("To be filled by O.E.M.", "0") ignored;
//   3. physical MAC (random / locally administered and shared virtual MACs ignored).
// A key that points at two or more assets matches nothing (ambiguous). A hostname never matches on
// its own. Tested in sourceMatch.test.ts.
import { classifyMac } from './identity'
import { normalizeHardwareUuid } from './machineIdentity'
import type { SourceRecord } from './integrations/types'

export type MatchKey = 'hardware_uuid' | 'serial' | 'mac'

const JUNK_SERIALS = new Set([
  'TO BE FILLED BY O.E.M.', 'TO BE FILLED BY OEM', 'DEFAULT STRING', 'SYSTEM SERIAL NUMBER', 'CHASSIS SERIAL NUMBER',
  'NOT SPECIFIED', 'NOT APPLICABLE', 'NONE', 'N/A', 'NA', 'NULL', 'INVALID', 'UNKNOWN', 'OEM', 'O.E.M.',
  '123456789', '0123456789', '1234567890', 'SERIAL', 'SN', 'XXXXXXXX',
])

/** Upper-case, trimmed, placeholders and too-short values dropped; else null. */
export function normalizeSerial(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const v = raw.trim().toUpperCase().replace(/\s+/g, ' ')
  if (v.length < 4 || JUNK_SERIALS.has(v)) return null
  if (/^(.)\1+$/.test(v.replace(/[\s-]/g, ''))) return null   // 0000, XXXX
  return v
}

export function recordMacs(macs: readonly string[]): string[] {
  const out = new Set<string>()
  for (const m of macs) {
    const { mac, macClass } = classifyMac(m)
    if (mac && macClass === 'global') out.add(mac)
  }
  return [...out]
}

/** Asset ids by key value, built from the tenant's assets (services/integrationSync.ts). */
export interface MatchIndex {
  hardware_uuid: Map<string, Set<string>>
  serial: Map<string, Set<string>>
  mac: Map<string, Set<string>>
}

export const emptyIndex = (): MatchIndex => ({ hardware_uuid: new Map(), serial: new Map(), mac: new Map() })

export function addToIndex(index: MatchIndex, key: MatchKey, rawValue: unknown, assetId: string): void {
  const value = key === 'hardware_uuid' ? normalizeHardwareUuid(rawValue)
    : key === 'serial' ? normalizeSerial(rawValue)
    : recordMacs([String(rawValue ?? '')])[0] ?? null
  if (!value) return
  const map = index[key]
  const set = map.get(value) ?? new Set<string>()
  set.add(assetId)
  map.set(value, set)
}

export interface MatchResult { assetId: string; matchedBy: MatchKey }

export function matchRecord(record: SourceRecord, index: MatchIndex): MatchResult | null {
  const one = (key: MatchKey, values: (string | null)[]): MatchResult | null => {
    const ids = new Set<string>()
    for (const v of values) for (const id of (v ? index[key].get(v) : undefined) ?? []) ids.add(id)
    return ids.size === 1 ? { assetId: [...ids][0]!, matchedBy: key } : null
  }
  return one('hardware_uuid', [normalizeHardwareUuid(record.hardware_uuid)])
    ?? one('serial', [normalizeSerial(record.serial)])
    ?? one('mac', recordMacs(record.macs))
}
