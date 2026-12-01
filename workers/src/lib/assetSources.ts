/**
 * "Seen by": the sources that have reported an asset (table asset_sources). PURE names and rules;
 * the writes are in services/assetSources.ts.
 *
 * Our sensors see the device; what the organisation told us (a connected tool, a spreadsheet, a
 * person) lists it. Last seen is the newest sensor sighting only: a register saying a laptop exists
 * is not a sighting.
 */

export const SOURCE_KINDS = ['agent', 'active_scan', 'passive', 'network_agent', 'integration', 'spreadsheet', 'manual'] as const
export type SourceKind = typeof SOURCE_KINDS[number]

/** The kinds that see the device itself (they move Last seen). */
export const SENSOR_KINDS: readonly SourceKind[] = ['agent', 'active_scan', 'passive', 'network_agent']

export const isSourceKind = (v: unknown): v is SourceKind => typeof v === 'string' && (SOURCE_KINDS as readonly string[]).includes(v)

/** The source kind of a scan upload (POST /scans/ingest scan_type). */
export function scanSourceKind(scanType: string): SourceKind {
  return scanType === 'passive' ? 'passive' : scanType === 'snmp' ? 'network_agent' : 'active_scan'
}

/** A source's last_seen moves at most this often (one write per source per hour per asset). */
export const SOURCE_REFRESH_MS = 60 * 60_000

export interface SourceSighting { assetId: string; tenantId: string | null; kind: SourceKind; ref?: string | null; at: Date }

/** One row per (asset, kind, ref), the newest sighting each: a scan upload can name a device twice. */
export function dedupeSightings(rows: readonly SourceSighting[]): SourceSighting[] {
  const out = new Map<string, SourceSighting>()
  for (const r of rows) {
    const k = `${r.assetId}|${r.kind}|${r.ref ?? ''}`
    const had = out.get(k)
    if (!had || had.at < r.at) out.set(k, { ...r, ref: r.ref ?? '' })
  }
  return [...out.values()]
}
