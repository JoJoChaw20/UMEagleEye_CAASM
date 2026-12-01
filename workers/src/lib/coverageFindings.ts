// Coverage findings: the gaps a CAASM shows, one list with one definition each (plan Part 6), used by the
// Inventory, the dashboard card, the reports and the Weekly Summary. PURE: the keys, the thresholds, the tab
// each opens and the network rule. The SQL of each asset finding is in services/coverageFindings.ts, so a
// count always equals the list it opens.
//
//   retired_active   marked retired, lost or disposed (by a person or a register) and seen since, or a
//                    register lists it retired or lost, seen in the last 7 days (raises an alert)
//   not_seen         in My Assets, in use, no sensor saw it in 30 days (added by hand and never seen: 30
//                    days after it was added)
//   no_agent         a computer or server in My Assets, in service, with no agent inventory
//   not_in_register  a computer, server or phone a sensor saw, listed by no register, MDM or spreadsheet
//                    (only while one is connected)
//   no_owner         in My Assets, in service, owner empty
//   waiting          in Discovered for more than 7 days, seen in the last 30, not added
//   unidentified     device type unknown, seen in the last 30 days
//   network          a network with assets of yours (other than an agent's own computer) where no agent
//                    listens or scans now, or with no full scan in 90 days (a network, not an asset)
// Tested in coverageFindings.test.ts.
import { STALE_DAYS } from './assetLifecycle'
import { SEEN_RECENT_DAYS } from './sourceChecks'
import type { CoverageState } from './agentRouting'

export const ASSET_FINDINGS = ['retired_active', 'not_seen', 'no_agent', 'not_in_register', 'no_owner', 'waiting', 'unidentified'] as const
export type AssetFinding = typeof ASSET_FINDINGS[number]
export type Finding = AssetFinding | 'network'
export const FINDINGS: readonly Finding[] = [...ASSET_FINDINGS, 'network']
export const isAssetFinding = (v: unknown): v is AssetFinding => typeof v === 'string' && (ASSET_FINDINGS as readonly string[]).includes(v)

export const NOT_SEEN_DAYS = STALE_DAYS            // 30, the one "Not seen" (lib/assetLifecycle.ts)
export const WAITING_DAYS = 7
export const RECENT_DAYS = 30                      // waiting and unidentified: seen this recently
export const RETIRED_SEEN_DAYS = SEEN_RECENT_DAYS  // 7
export const FULL_SCAN_DAYS = 90
export const ACTIVE_NETWORK_DAYS = 30

/** The Inventory tab a finding's list lives in (its SQL already holds the My Assets part). */
export const FINDING_SCOPE: Record<AssetFinding, 'mine' | 'discovered' | 'any'> = {
  retired_active: 'any', not_seen: 'mine', no_agent: 'mine', not_in_register: 'any', no_owner: 'mine', waiting: 'discovered', unidentified: 'any',
}

export type NetworkGap = 'no_sensor' | 'no_full_scan'

/**
 * Why a network is not covered, or null. Only networks with assets of yours count (a café a laptop visited
 * holds none); an agent's own computer does not count, since it is the sensor. No agent listening or
 * scanning there now (none, all offline, or the one there left) comes first; else no completed full scan
 * in FULL_SCAN_DAYS.
 */
export function networkGap(n: {
  state: CoverageState | null
  ownAssets: number
  lastFullScanAt: string | null
}, now: Date): NetworkGap | null {
  if (n.ownAssets <= 0) return null
  if (n.state === null || n.state === 'no_agent' || n.state === 'left' || n.state === 'offline') return 'no_sensor'
  const at = n.lastFullScanAt ? Date.parse(n.lastFullScanAt) : NaN
  if (!Number.isFinite(at) || now.getTime() - at > FULL_SCAN_DAYS * 86400_000) return 'no_full_scan'
  return null
}

/** Share of assets confirmed by two or more sources, one decimal rounded down (null without assets). */
export const confirmedShare = (confirmed: number, total: number): number | null =>
  total ? Math.floor((1000 * confirmed) / total) / 10 : null
