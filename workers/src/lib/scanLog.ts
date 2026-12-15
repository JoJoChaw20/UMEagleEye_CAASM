/**
 * Discovery log (scan_results.raw_results) housekeeping. PURE (no DB); tested by
 * scripts/scan-log-demo.ts.
 *
 *  - mergePassiveHosts: an agent's passive uploads within an hour are folded into ONE
 *    Discovery record instead of one record per upload (about one a minute).
 *  - planScanLogPurge: when an asset is deleted, its host entries leave the Discovery
 *    log too, and records left with no hosts by that are deleted.
 */
import { normalizeMac } from './mac'
import { D1_VALUE_TARGET, jsonBytes, shrinkObject } from './valueSize'

/** Passive uploads from one agent within this window share one Discovery record. */
export const PASSIVE_FOLD_MINUTES = 60

type HostEntry = Record<string, unknown>

const entryIp = (h: HostEntry): string | null => (typeof h['ip'] === 'string' && h['ip'] ? h['ip'] : null)
const entryMac = (h: HostEntry): string | null => normalizeMac(typeof h['mac'] === 'string' ? h['mac'] : null)
const asEntries = (raw: unknown): HostEntry[] =>
  Array.isArray(raw) ? raw.filter((h): h is HostEntry => typeof h === 'object' && h !== null) : []

/**
 * Hosts already in an open passive record plus a new upload. A host is the same entry
 * when IP and MAC both match; the newer upload replaces it in place (latest names and
 * services). The same IP with another MAC is another device (DHCP reuse): both stay.
 * New hosts are appended, so the record reads in the order hosts were first heard.
 */
export function mergePassiveHosts(existing: unknown, incoming: HostEntry[]): HostEntry[] {
  const key = (h: HostEntry) => `${entryIp(h) ?? ''}|${entryMac(h) ?? ''}`
  const merged = asEntries(existing)
  const index = new Map(merged.map((h, i) => [key(h), i]))
  for (const h of incoming) {
    const k = key(h)
    const at = index.get(k)
    if (at !== undefined) merged[at] = h
    else { index.set(k, merged.length); merged.push(h) }
  }
  return merged
}

export interface ScanLogRow {
  scanId: string
  status: string
  rawResults: unknown
}
export interface ScanLogPurge {
  updates: { scanId: string; rawResults: HostEntry[]; hostsDiscovered: number }[]
  deletes: string[]
  entriesRemoved: number
}

/**
 * The deleted asset's entries in the Discovery log. An entry is the asset's only when
 * its IP is one the asset had AND its MAC is one of the asset's MACs or absent. A MAC
 * alone is not enough (shared virtual MACs such as the KM-TEST loopback 02:00:4c:4f:4f:50
 * are the same on every PC) and neither is an IP alone (DHCP gives it to another device).
 * Records still in progress are left alone. A record that this empties is deleted; one
 * that never had hosts ("Completed / 0 hosts") is not touched.
 */
export function planScanLogPurge(rows: ScanLogRow[], asset: { ips: string[]; macs: (string | null)[] }): ScanLogPurge {
  const ips = new Set(asset.ips.filter(Boolean))
  const macs = new Set(asset.macs.map(m => normalizeMac(m)).filter((m): m is string => !!m))
  const isAssets = (h: HostEntry) => {
    const ip = entryIp(h)
    if (!ip || !ips.has(ip)) return false
    const mac = entryMac(h)
    return mac === null || macs.has(mac)
  }
  const out: ScanLogPurge = { updates: [], deletes: [], entriesRemoved: 0 }
  for (const row of rows) {
    if (row.status === 'pending' || row.status === 'running') continue
    const hosts = asEntries(row.rawResults)
    const kept = hosts.filter(h => !isAssets(h))
    const removed = hosts.length - kept.length
    if (removed === 0) continue
    out.entriesRemoved += removed
    if (kept.length === 0) out.deletes.push(row.scanId)
    else out.updates.push({ scanId: row.scanId, rawResults: kept, hostsDiscovered: kept.length })
  }
  return out
}

export interface HostAssetCandidate {
  assetId: string
  hostname: string | null
  inMyAssets: boolean
  /** Every IP the asset has had, and the ones it holds now */
  ips: string[]
  currentIps: string[]
  macs: (string | null)[]
}

/**
 * The asset each Discovery host entry became (the same rule as planScanLogPurge: the IP
 * is one the asset had, and the MAC is one of its MACs or absent). When several assets
 * fit, one holding the IP now wins, then one with the entry's MAC. Null: no asset (it
 * was deleted, or the entry predates identity tracking).
 */
export function resolveHostAssets(hosts: unknown, candidates: HostAssetCandidate[]): (HostAssetCandidate | null)[] {
  const prepared = candidates.map(c => ({
    c,
    ips: new Set(c.ips),
    current: new Set(c.currentIps),
    macs: new Set(c.macs.map(m => normalizeMac(m)).filter((m): m is string => !!m)),
  }))
  return asEntries(hosts).map(h => {
    const ip = entryIp(h)
    if (!ip) return null
    const mac = entryMac(h)
    const fits = prepared.filter(p => p.ips.has(ip) && (mac === null || p.macs.has(mac)))
    if (fits.length === 0) return null
    const score = (p: typeof fits[number]) => (p.current.has(ip) ? 2 : 0) + (mac !== null && p.macs.has(mac) ? 1 : 0)
    fits.sort((a, b) => score(b) - score(a))
    return fits[0]!.c
  })
}

// ── a Discovery record is one D1 value (2 MB at most) ────────────────────────────────────────────

/** The fields of a host entry that identify it and name its asset: never cut. */
const HOST_KEEP = ['ip', 'mac', 'hostname', 'mac_vendor', 'description', 'suggestion', 'snmp_sysname'] as const
/** One host entry is cut to these sizes in turn (all hosts over the size, the largest first) until the record fits. */
const HOST_CAPS = [16_384, 2_048, 512] as const

export interface HostLogFit {
  hosts: HostEntry[]
  /** null: the log fits and `hosts` is the array passed in, untouched */
  trimmed: { original_hosts: number; kept_hosts: number; hosts_trimmed: number; original_bytes: number } | null
}

/**
 * The hosts of a Discovery record (scan_results.raw_results) cut to fit `target` bytes of JSON. Normal records (a few
 * hundred KB at 4,096 hosts) come back as they are. A bigger one loses detail, not hosts: the heaviest entries first have
 * their long lists (ports, interfaces) cut to the first items, with `truncated` and `truncated_fields` on the entry; only
 * when every entry is down to its identity fields do the last hosts leave the record (kept_hosts says how many stayed).
 */
export function fitHostLog(hosts: HostEntry[], target: number = D1_VALUE_TARGET): HostLogFit {
  const originalBytes = jsonBytes(hosts)
  if (originalBytes <= target) return { hosts, trimmed: null }
  const out = hosts.slice()
  const sizes = out.map((h) => jsonBytes(h))
  let total = originalBytes
  const marked = new Set<number>()
  for (const cap of HOST_CAPS) {
    const order = out.map((_, i) => i).filter((i) => sizes[i]! > cap).sort((a, b) => sizes[b]! - sizes[a]! || a - b)
    for (const i of order) {
      if (total <= target) break
      const { value } = shrinkObject(out[i]!, 'a host entry', { target: cap, keep: HOST_KEEP, bestEffort: true })
      const n = jsonBytes(value)
      total -= sizes[i]! - n
      sizes[i] = n
      out[i] = value
      marked.add(i)
    }
    if (total <= target) break
  }
  let kept = out.length
  while (total > target && kept > 0) total -= sizes[--kept]! + 1
  return {
    hosts: out.slice(0, kept),
    trimmed: { original_hosts: hosts.length, kept_hosts: kept, hosts_trimmed: marked.size, original_bytes: originalBytes },
  }
}
