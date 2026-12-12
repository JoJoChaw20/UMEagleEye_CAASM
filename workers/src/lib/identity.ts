/**
 * Asset identity resolver — replaces IP-keyed identity with a device/address
 * split and ordered matching rules. See the prompt spec "Asset identity:
 * matching rules and data model".
 *
 * This module has two layers:
 *   1. PURE core (classifyMac, sanitizeHostKey, deriveNetworkKey, matchAsset) —
 *      no DB access, fully unit-testable (see scripts/identity-demo.ts).
 *   2. DB wrapper (resolveAssetIdentity) — fetches candidate rows for the pure
 *      matcher and returns a decision the caller executes.
 */
import { and, eq, isNotNull, isNull, or, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { ascPg, descPg, inJson } from '../db/d1Sql'
import { assets, assetAddresses, assetIdentifiers } from '../db/schema.d1'
import { normalizeMac } from './mac'
import { isGenericHostname } from './hostnames'
import type { IdentityPrefetch } from './ingest-plan'
import type { AssetBaseline } from '../services/drift'

// ── MAC classification ───────────────────────────────────────────
export type MacClass = 'invalid' | 'local' | 'global'

// Shared / virtual / protocol MACs that must never identify a unique device.
const SHARED_VIRTUAL_PATTERNS: RegExp[] = [
  /^02:00:4c:4f:4f:50$/,          // Microsoft KM-TEST loopback
  /^00:50:56:c0:00:0[0-9a-f]$/,   // VMware host-only / NAT adapters
  /^00:00:5e:00:01:[0-9a-f]{2}$/, // VRRP virtual router
  /^00:00:5e:00:02:[0-9a-f]{2}$/, // VRRP for IPv6
  /^00:00:0c:07:ac:[0-9a-f]{2}$/, // Cisco HSRP version 1 virtual
  /^00:00:0c:9f:f[0-9a-f]:[0-9a-f]{2}$/, // Cisco HSRP version 2 virtual (GNS3 lab, 1 Nov: 00:00:0c:9f:f0:67)
  /^00:05:73:a0:0[0-9a-f]:[0-9a-f]{2}$/, // Cisco HSRP for IPv6
  /^00:07:b4:0[0-3]:[0-9a-f]{2}:[0-9a-f]{2}$/, // Cisco GLBP virtual
  /^02:bf:/,                      // Microsoft NLB
]

/**
 * Normalize + classify a MAC.
 *  - invalid: null / broadcast / multicast (first-byte bit0 set) / all-zeros
 *  - local:   locally-administered bit set (first-byte bit1) OR shared/virtual
 *  - global:  everything else valid (a real burned-in OUI)
 * Returns the normalized MAC (null when invalid, so callers treat it as "no MAC").
 */
export function classifyMac(raw: unknown): { mac: string | null; macClass: MacClass } {
  const mac = normalizeMac(raw)
  if (!mac) return { mac: null, macClass: 'invalid' }
  if (mac === 'ff:ff:ff:ff:ff:ff') return { mac: null, macClass: 'invalid' }
  if (mac === '00:00:00:00:00:00') return { mac: null, macClass: 'invalid' }

  const firstByte = parseInt(mac.slice(0, 2), 16)
  if (firstByte & 0x01) return { mac: null, macClass: 'invalid' }        // multicast
  if ((firstByte & 0x02) !== 0 || SHARED_VIRTUAL_PATTERNS.some(re => re.test(mac))) {
    return { mac, macClass: 'local' }                                     // locally administered / virtual
  }
  return { mac, macClass: 'global' }
}

/** True when a normalized MAC is on the shared/virtual list (VMware, VRRP, HSRP,
 *  MS NLB/loopback). Such MACs must never identify a unique device, so duplicate
 *  detection must never group assets on them. Reuses the same SHARED_VIRTUAL list. */
export function isSharedVirtualMac(mac: string | null | undefined): boolean {
  if (!mac) return false
  const n = normalizeMac(mac)
  return n != null && SHARED_VIRTUAL_PATTERNS.some(re => re.test(n))
}

/**
 * The MAC a scan observation identifies its device by: classifyMac, except that a
 * shared/virtual MAC counts as no MAC. Several routers answer for an HSRP/VRRP/GLBP
 * address with the same virtual MAC, and an active router's HSRP hellos carry its own
 * interface IP with the virtual MAC, so passive listening paired 142.19.0.11 with
 * 00:00:0c:9f:f0:67 while Nmap saw the router's real c4:01:5b:8c:00:00. Matched as a
 * device MAC, each alternation looked like "another device took this IP" (rule 5) and
 * made a new asset (three for one router in 30 min). Without it the observation matches
 * by IP (rule 4) and the asset keeps its real MAC.
 */
export function identityMac(raw: unknown): { mac: string | null; macClass: MacClass } {
  const c = classifyMac(raw)
  return c.mac && isSharedVirtualMac(c.mac) ? { mac: null, macClass: 'invalid' } : c
}

// ── Host key sanitisation ────────────────────────────────────────
/** Lowercase a host identifier; return null for empty or generic/default names. The default names
 *  are the one list in lib/hostnames.ts (it had its own, which disagreed: "MacBook-Pro" was generic
 *  for duplicate review but a key here). */
export function sanitizeHostKey(raw: unknown): string | null {
  if (typeof raw !== 'string') return null
  const v = raw.trim().toLowerCase()
  if (!v) return null
  if (isGenericHostname(v)) return null
  return v
}

// ── Network key ──────────────────────────────────────────────────
/**
 * Network scope key = the host IP's IPv4 /24 (e.g. "192.168.0.0/24") — IDENTICAL
 * to the migration backfill. Deliberately stable: it does NOT depend on whether a
 * scan saw the gateway, and does not change between active and passive ingest.
 * network.{subnet,gateway_ip,gateway_mac} are still accepted and stored on the
 * scan result, but are not used for the key. IPv6 / unparseable IP → null, and
 * manual/CSV → null (both unscoped).
 */
export function deriveNetworkKey(input: { ip: string; isManualSource?: boolean }): string | null {
  if (input.isManualSource) return null
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec((input.ip ?? '').trim())
  if (!m) return null                                   // IPv6 or unparseable → unscoped
  const o = [m[1], m[2], m[3], m[4]].map(Number)
  if (o.some(n => n > 255)) return null                 // invalid octet → unscoped
  return `${o[0]}.${o[1]}.${o[2]}.0/24`
}

// ── Pure matcher ─────────────────────────────────────────────────
export type MatchRuleLabel = 1 | '1-agent' | '1-past' | '1-listed' | 2 | '2-name' | 3 | 4 | 5 | 6 | '1-possible-duplicate'

export interface MatcherInput {
  macClass: MacClass
  mac: string | null       // normalized; null when invalid/no MAC
  ip: string
  hostKey: string | null   // already sanitised
  networkKey: string | null
}

export interface CandidateAddress {
  addressId: string
  assetId: string
  networkKey: string | null
  ipAddress: string
  macAddress: string | null
  assetDeviceType: string
}

export interface MatcherCandidates {
  /** Current (ended_at NULL) addresses whose mac == input.mac, any network. */
  macAddresses: CandidateAddress[]
  /** Assets with host_key == input.hostKey AND a current address on input.networkKey. */
  hostKeyAssetIds: string[]
  /** Current addresses matching (networkKey+ip), or an unscoped row with that ip. */
  netIpAddresses: CandidateAddress[]
  /** Assets whose own agent reported input.mac as one of its physical NICs
   *  (asset_identifiers kind 'mac'), preferred asset first. */
  agentMacAssetIds?: string[]
  /** ENDED addresses with input.mac (global only), the most recently seen first: the
   *  device was here before and its address was ended since (rule 1-past). */
  pastMacAddresses?: CandidateAddress[]
  /** Rule 2-name: current addresses on input.networkKey of assets with the same specific
   *  (non-generic) name, whose own MAC is another private one not seen for ROTATION_GAP_MS
   *  and not in this upload. The caller applies those conditions (ingest-plan.ts). */
  nameAddresses?: CandidateAddress[]
  /** Rule 1-listed: assets a connected tool lists with input.mac (asset_identifiers source
   *  'integration'), a device no sensor has seen yet. Weaker than an agent's word, so only used when
   *  no address, agent or past address has the MAC, and only when exactly one asset is listed with it. */
  listedMacAssetIds?: string[]
}

/** A private MAC's old address must have gone quiet this long before a new private MAC with
 *  the same name is taken for the same device (rule 2-name): two devices present at once are
 *  both heard within a few passive uploads (5 min apart). */
export const ROTATION_GAP_MS = 10 * 60_000

export type MatchDecision =
  | { rule: 1; assetId: string; matchedAddressId: string }
  | { rule: '1-agent'; assetId: string; matchedAddressId: null }
  | { rule: '1-past'; assetId: string; matchedAddressId: null }
  | { rule: '1-listed'; assetId: string; matchedAddressId: null }
  | { rule: '1-possible-duplicate'; assetId: null; possibleDuplicateOf: string }
  | { rule: 2; assetId: string; matchedAddressId: string }
  | { rule: '2-name'; assetId: string; matchedAddressId: string }
  | { rule: 3; assetId: string; matchedAddressId: null }
  | { rule: 4; assetId: string; matchedAddressId: string }
  | { rule: 5; assetId: null; endAddressId: string }
  | { rule: 6; assetId: null }

/**
 * First-match-wins matcher. Hostname alone NEVER matches (callers pass a
 * sanitised hostKey, and rule 3 additionally requires a same-network address).
 *
 * Tiebreakers: when several legacy assets (IP-keyed era) share a MAC or IP, the
 * candidate arrays MUST be ordered so the preferred asset is first — most recent
 * `last_seen`, then oldest `created_at`. resolveAssetIdentity enforces this via
 * ORDER BY; this matcher then deterministically takes index 0 / the first `find`.
 */
export function matchAsset(input: MatcherInput, cand: MatcherCandidates): MatchDecision {
  const usableMac = input.macClass === 'global' || input.macClass === 'local'

  // Rule 1 — global MAC, any network. When the agent on a machine reported this MAC as one of its
  // own NICs, that machine is the device, even if another asset (made earlier by a scan or the
  // network agent) has the MAC on a more recent address: lab VM, 9 Nov — its second NIC, first
  // seen in a router's ARP table as a separate device, kept winning over the VM's own asset.
  const vouched = cand.agentMacAssetIds ?? []
  if (input.macClass === 'global' && vouched.length > 0
    && !cand.macAddresses.some((a) => vouched.includes(a.assetId))) {
    return { rule: '1-agent', assetId: vouched[0]!, matchedAddressId: null }
  }
  if (input.macClass === 'global' && cand.macAddresses.length > 0) {
    const hit = cand.macAddresses.find((a) => vouched.includes(a.assetId)) ?? cand.macAddresses[0]!
    // The "network/server device on a different network" exception applies ONLY
    // when BOTH keys are non-null and differ. An unscoped matched address
    // (network_key NULL, e.g. a manual asset) counts as compatible → still merge
    // (the caller fills in its network_key on match). Never when the machine's own agent
    // reported this MAC: one card with addresses on two networks (lab VM's ens33,
    // 192.168.36.50 and GNS3's 10.99.0.10, 9 Nov) is that machine, not a second device.
    const crossNetwork = hit.networkKey !== null && input.networkKey !== null && hit.networkKey !== input.networkKey
    if ((hit.assetDeviceType === 'network' || hit.assetDeviceType === 'server') && crossNetwork && !vouched.includes(hit.assetId)) {
      // A router/server's global MAC seen on a different network is more likely a
      // second device sharing an uplink than the same box — do NOT merge.
      return { rule: '1-possible-duplicate', assetId: null, possibleDuplicateOf: hit.assetId }
    }
    return { rule: 1, assetId: hit.assetId, matchedAddressId: hit.addressId }
  }

  // Rule 1-agent — global MAC that the agent on a machine reported for one of its own
  // NICs, although no scan has seen it there yet (a laptop scanned on Wi-Fi whose agent
  // also lists its Ethernet MAC). The machine vouches for it, so any network matches.
  if (input.macClass === 'global' && cand.agentMacAssetIds?.length) {
    return { rule: '1-agent', assetId: cand.agentMacAssetIds[0]!, matchedAddressId: null }
  }

  // Rule 1-past — global MAC whose address was ENDED. A burned-in MAC is one device, so it
  // is still that device: before this rule, a router whose address another device had
  // taken (two sites on 192.168.0.0/24: the lab's router took .1 on 29 Oct) came back
  // as a new asset (1 Nov). The router/server exception of rule 1 applies here too.
  if (input.macClass === 'global' && cand.pastMacAddresses?.length) {
    const hit = cand.pastMacAddresses[0]!
    const crossNetwork = hit.networkKey !== null && input.networkKey !== null && hit.networkKey !== input.networkKey
    if ((hit.assetDeviceType === 'network' || hit.assetDeviceType === 'server') && crossNetwork) {
      return { rule: '1-possible-duplicate', assetId: null, possibleDuplicateOf: hit.assetId }
    }
    return { rule: '1-past', assetId: hit.assetId, matchedAddressId: null }
  }

  // Rule 1-listed — a global MAC a connected tool (a register, a device manager) lists for exactly one
  // device that no sensor has seen with it: the first sighting of a listed laptop joins its asset
  // instead of making a second one. Below every sensor rule, so a register typo cannot pull a device
  // our scans or an agent already know into another asset.
  if (input.macClass === 'global' && cand.listedMacAssetIds?.length === 1) {
    return { rule: '1-listed', assetId: cand.listedMacAssetIds[0]!, matchedAddressId: null }
  }

  // Rule 2 — local MAC + same network. An unscoped address (network_key NULL) is
  // eligible only when its IP equals the incoming IP (treat it as the same network).
  if (input.macClass === 'local' && input.networkKey !== null) {
    const hit = cand.macAddresses.find(a =>
      a.networkKey === input.networkKey ||
      (a.networkKey === null && a.ipAddress === input.ip))
    if (hit) return { rule: 2, assetId: hit.assetId, matchedAddressId: hit.addressId }
  }

  // Rule 2-name — a private MAC the device rotated (iOS and Android give each network, and
  // from time to time, a new random MAC): the same specific name (mDNS, NetBIOS, DHCP) on the
  // same network as exactly ONE device whose own private MAC has gone quiet. Two candidates,
  // or the old MAC still heard, and it is left to Duplicates review (lib/duplicates.ts).
  if (input.macClass === 'local' && input.networkKey !== null && cand.nameAddresses?.length) {
    const assetsNamed = new Set(cand.nameAddresses.map(a => a.assetId))
    if (assetsNamed.size === 1) {
      const hit = cand.nameAddresses[0]!
      return { rule: '2-name', assetId: hit.assetId, matchedAddressId: hit.addressId }
    }
  }

  // Rule 3 — host_key + same network.
  if (input.hostKey && input.networkKey !== null && cand.hostKeyAssetIds.length > 0) {
    return { rule: 3, assetId: cand.hostKeyAssetIds[0]!, matchedAddressId: null }
  }

  // Rules 4 / 5 — current (net+ip) or unscoped-ip address. netIpAddresses already
  // includes unscoped rows (network_key NULL) with the matching IP, so rule 5
  // (same IP, different valid MAC) applies to unscoped manual assets too.
  const ipHit = cand.netIpAddresses[0]
  if (ipHit) {
    if (!usableMac || ipHit.macAddress === null) {
      return { rule: 4, assetId: ipHit.assetId, matchedAddressId: ipHit.addressId } // fill MAC/network
    }
    if (input.mac && ipHit.macAddress !== input.mac) {
      return { rule: 5, assetId: null, endAddressId: ipHit.addressId }              // different device on reused IP
    }
    return { rule: 4, assetId: ipHit.assetId, matchedAddressId: ipHit.addressId }   // same MAC (unscoped local)
  }

  // Rule 6 — new asset.
  return { rule: 6, assetId: null }
}

// ── DB wrapper ───────────────────────────────────────────────────
export interface ResolveInput {
  tenantId: string | null
  ip: string
  rawMac: unknown
  hostKey: unknown
  isManualSource: boolean
  /** The network key from lib/networkScope.ts; derived (/24) when absent. */
  networkKey?: string | null
}

export interface ResolveResult {
  rule: MatchRuleLabel
  assetId: string | null            // null → create a new asset
  possibleDuplicateOf: string | null
  endAddressId: string | null       // rule 5: old address to end before inserting the new device
  /** The matched asset's current address on THIS network, if any — lets the
   *  caller detect an IP change (DHCP) and fill MAC/network onto an existing row. */
  currentAddress: { addressId: string; ipAddress: string; macAddress: string | null; networkKey: string | null } | null
  mac: string | null                // normalized/classified MAC (null if unusable)
  macClass: MacClass
  hostKey: string | null            // sanitised host key
  networkKey: string | null         // the network key (or null); caller stamps it on address rows
}

const tenantCond = (tenantId: string | null) =>
  tenantId ? eq(assetAddresses.tenantId, tenantId) : isNull(assetAddresses.tenantId)

/**
 * Resolve which asset an observed (ip, mac, hostKey, network) belongs to.
 * Read-only: fetches candidates and runs the pure matcher. The caller performs
 * the UPDATE or INSERT (and the address-row writes) so a new asset's id is
 * available for its address row. See scans.ts for the write sequencing + the
 * unique-violation retry that makes the check-then-insert race harmless.
 */
/** A current address row, as addressesToEnd sees it. */
export interface CurrentAddressRow {
  addressId: string
  assetId: string
  networkKey: string | null
  ipAddress: string
  macAddress: string | null
}

/**
 * PURE: the current addresses to end when `assetId` is recorded at (networkKey, ip) with
 * `mac`, other than the row being kept (`keepAddressId`):
 *  - another device's address on the same network and IP: the IP was given to this one
 *    (one current holder per network and IP, idx_addr_current);
 *  - this device's addresses on OTHER networks with the SAME MAC: one network card is on
 *    one network at a time, so a laptop that moved from the lab to home is no longer at
 *    the lab. Different MACs (Wi-Fi and Ethernet, a VPN adapter) can be current together.
 * Unscoped rows (network_key NULL, typed in by hand) are left alone. Exported for tests.
 */
export function addressesToEnd(
  rows: CurrentAddressRow[],
  rec: { assetId: string; networkKey: string | null; ip: string; mac: string | null; keepAddressId?: string | null; ownIps?: readonly string[] | null },
): string[] {
  if (rec.networkKey === null) return []
  const out: string[] = []
  for (const r of rows) {
    if (r.addressId === rec.keepAddressId || r.networkKey === null) continue
    const sameSpot = r.networkKey === rec.networkKey && r.ipAddress === rec.ip
    if (r.assetId !== rec.assetId && sameSpot) out.push(r.addressId)
    // The same card on another network: it moved (a laptop from the lab to home)... unless the
    // machine's own agent still lists that address on its cards (`ownIps`, from its inventory):
    // then the card holds both, and both stay current.
    else if (r.assetId === rec.assetId && rec.mac && r.macAddress === rec.mac && r.networkKey !== rec.networkKey
      && !rec.ownIps?.includes(r.ipAddress)) out.push(r.addressId)
  }
  return out
}

/**
 * PURE: the addresses a typed-in IP (manual add, CSV import, no network known) may match. Unscoped
 * rows with that IP, as before; and the current address a scan or agent recorded at that IP on a
 * network, when exactly ONE device holds it and its MAC does not contradict a typed MAC. Before
 * this, a typed IP never matched a scanned device on that IP, so adding a server the scans had
 * already found made a second asset. Two offices on the same private range hold the IP twice:
 * ambiguous, no match. A typed MAC that differs from the scanned one: another device, no match
 * (the scanned address is left alone, not ended as rule 5 would).
 */
export function manualIpCandidates<T extends { assetId: string; networkKey: string | null; ipAddress: string; macAddress: string | null }>(
  rows: readonly T[], ip: string, mac: string | null,
): T[] {
  const here = rows.filter(r => r.ipAddress === ip)
  const unscoped = here.filter(r => r.networkKey === null)
  const scoped = here.filter(r => r.networkKey !== null)
  const holders = new Set(scoped.map(r => r.assetId))
  const fits = holders.size === 1 && scoped.every(r => !mac || !r.macAddress || r.macAddress === mac)
  return [...unscoped, ...(fits ? scoped : [])]
}

/**
 * PURE: which current address a manual write (add, edit, CSV) records `ip` on: the asset's address
 * already at that IP (refreshed), else its typed-in address (moved to the IP), else a new typed-in
 * row (addressId null). An address a scan or agent recorded on a network belongs to that sensor and
 * is never moved to a typed IP (it would claim the device sits at an address nobody saw it use).
 */
export function manualAddressTarget(
  rows: readonly { addressId: string; networkKey: string | null; ipAddress: string }[], ip: string,
): { addressId: string | null } {
  const same = rows.find(r => r.ipAddress === ip)
  if (same) return { addressId: same.addressId }
  const typed = rows.find(r => r.networkKey === null)
  return { addressId: typed?.addressId ?? null }
}

export async function resolveAssetIdentity(db: DB, input: ResolveInput): Promise<ResolveResult> {
  const { mac, macClass } = identityMac(input.rawMac)
  const hostKey = sanitizeHostKey(input.hostKey)
  const networkKey = input.networkKey !== undefined && !input.isManualSource
    ? input.networkKey
    : deriveNetworkKey({ ip: input.ip, isManualSource: input.isManualSource })
  const usableMac = macClass === 'global' || macClass === 'local'

  // Tiebreaker ordering for all candidate sets: most-recent last_seen, then oldest
  // created_at — so legacy duplicates resolve to a single deterministic asset.
  const tiebreak = [descPg(assetAddresses.lastSeen), ascPg(assets.createdAt)] as const

  // Candidate set 1 — current addresses with this MAC (any network), + device type.
  let macAddresses: CandidateAddress[] = []
  if (usableMac && mac) {
    const rows = await db
      .select({
        addressId: assetAddresses.addressId,
        assetId: assetAddresses.assetId,
        networkKey: assetAddresses.networkKey,
        ipAddress: assetAddresses.ipAddress,
        macAddress: assetAddresses.macAddress,
        assetDeviceType: assets.deviceType,
      })
      .from(assetAddresses)
      .innerJoin(assets, eq(assets.assetId, assetAddresses.assetId))
      .where(and(tenantCond(input.tenantId), isNull(assetAddresses.endedAt), eq(assetAddresses.macAddress, mac)))
      .orderBy(...tiebreak)
    macAddresses = rows as CandidateAddress[]
  }

  // Candidate set 2 — assets with this host_key AND a current address on this
  // network, OR an unscoped address with the incoming IP (same-network by IP).
  let hostKeyAssetIds: string[] = []
  if (hostKey && networkKey !== null) {
    const rows = await db
      .select({ assetId: assetAddresses.assetId })
      .from(assetAddresses)
      .innerJoin(assets, eq(assets.assetId, assetAddresses.assetId))
      .where(and(
        tenantCond(input.tenantId),
        isNull(assetAddresses.endedAt),
        eq(assets.hostKey, hostKey),
        or(
          eq(assetAddresses.networkKey, networkKey),
          and(isNull(assetAddresses.networkKey), eq(assetAddresses.ipAddress, input.ip)),
        ),
      ))
      .orderBy(...tiebreak)
    hostKeyAssetIds = rows.map(r => r.assetId)
  }

  // Candidate set 3 — current address on (network+ip), or an unscoped row with that ip. A typed-in
  // IP (no network) reads every current row at the IP and keeps what manualIpCandidates allows.
  const ipScopeCond = networkKey !== null
    ? or(eq(assetAddresses.networkKey, networkKey), isNull(assetAddresses.networkKey))
    : input.isManualSource ? undefined : isNull(assetAddresses.networkKey)
  const netIpRows = await db
    .select({
      addressId: assetAddresses.addressId,
      assetId: assetAddresses.assetId,
      networkKey: assetAddresses.networkKey,
      ipAddress: assetAddresses.ipAddress,
      macAddress: assetAddresses.macAddress,
      assetDeviceType: assets.deviceType,
    })
    .from(assetAddresses)
    .innerJoin(assets, eq(assets.assetId, assetAddresses.assetId))
    .where(and(tenantCond(input.tenantId), isNull(assetAddresses.endedAt), eq(assetAddresses.ipAddress, input.ip), ipScopeCond))
    .orderBy(...tiebreak)
  const netIpAddresses = input.isManualSource && networkKey === null
    ? manualIpCandidates(netIpRows as CandidateAddress[], input.ip, usableMac ? mac : null)
    : netIpRows as CandidateAddress[]

  // Candidate set 4 — assets whose agent reported this (global) MAC, and (rule 1-listed) assets a
  // connected tool lists with it.
  let agentMacAssetIds: string[] = []
  let listedMacAssetIds: string[] = []
  if (macClass === 'global' && mac && input.tenantId) {
    const rows = await db.select({ assetId: assetIdentifiers.assetId, source: assetIdentifiers.source }).from(assetIdentifiers)
      .where(and(eq(assetIdentifiers.tenantId, input.tenantId), eq(assetIdentifiers.kind, 'mac'), eq(assetIdentifiers.value, mac)))
      .orderBy(descPg(assetIdentifiers.lastSeen), ascPg(assetIdentifiers.assetId))
    agentMacAssetIds = [...new Set(rows.filter(r => r.source !== 'integration').map(r => r.assetId))]
    listedMacAssetIds = [...new Set(rows.filter(r => r.source === 'integration').map(r => r.assetId))]
  }

  // Candidate set 5 — ended addresses with this global MAC (rule 1-past), only needed
  // when no current address and no agent has it.
  let pastMacAddresses: CandidateAddress[] = []
  if (macClass === 'global' && mac && macAddresses.length === 0 && agentMacAssetIds.length === 0) {
    const rows = await db
      .select({
        addressId: assetAddresses.addressId,
        assetId: assetAddresses.assetId,
        networkKey: assetAddresses.networkKey,
        ipAddress: assetAddresses.ipAddress,
        macAddress: assetAddresses.macAddress,
        assetDeviceType: assets.deviceType,
      })
      .from(assetAddresses)
      .innerJoin(assets, eq(assets.assetId, assetAddresses.assetId))
      .where(and(tenantCond(input.tenantId), isNotNull(assetAddresses.endedAt), eq(assetAddresses.macAddress, mac)))
      .orderBy(descPg(assetAddresses.lastSeen), ascPg(assets.createdAt))
      .limit(5)
    pastMacAddresses = rows as CandidateAddress[]
  }

  const decision = matchAsset(
    { macClass, mac, ip: input.ip, hostKey, networkKey },
    { macAddresses, hostKeyAssetIds, netIpAddresses, agentMacAssetIds, pastMacAddresses, listedMacAssetIds },
  )

  // For an UPDATE match, find the asset's current address on THIS network so the
  // caller can detect an IP change (DHCP) or fill MAC/network onto an empty row.
  let currentAddress: ResolveResult['currentAddress'] = null
  if (decision.assetId) {
    const matchById = (id: string) =>
      netIpAddresses.find(a => a.addressId === id) ?? macAddresses.find(a => a.addressId === id)
    // Only an address on THIS network: a MAC match on another network is not "the address
    // that changed" (recordMatchedAddress ends it as a same-MAC address elsewhere).
    const sameNet = (a: CandidateAddress | undefined) => a && (a.networkKey === networkKey || a.networkKey === null) ? a : undefined
    const direct = 'matchedAddressId' in decision && decision.matchedAddressId
      ? sameNet(matchById(decision.matchedAddressId))
      : undefined
    const mineHere = [...netIpAddresses, ...macAddresses].filter(a => a.assetId === decision.assetId && a.networkKey === networkKey)
    const onThisNet = direct ?? mineHere.find(a => a.ipAddress === input.ip) ?? mineHere[0]
    if (onThisNet) {
      currentAddress = {
        addressId: onThisNet.addressId,
        ipAddress: onThisNet.ipAddress,
        macAddress: onThisNet.macAddress,
        networkKey: onThisNet.networkKey,
      }
    }
  }

  return {
    rule: decision.rule,
    assetId: decision.assetId,
    possibleDuplicateOf: decision.rule === '1-possible-duplicate' ? decision.possibleDuplicateOf : null,
    endAddressId: decision.rule === 5 ? decision.endAddressId : null,
    currentAddress,
    mac,
    macClass,
    hostKey,
    networkKey,
  }
}

// ── Batch prefetch ───────────────────────────────────────────────
/**
 * Fetch, in at most THREE queries for the whole batch, every candidate row the
 * in-memory planner (lib/ingest-plan.ts) needs: current addresses whose MAC is in
 * the batch, current addresses whose IP is in the batch, and assets whose host_key
 * is in the batch (joined to their current addresses). Replaces the old ~3
 * queries-per-host, keeping subrequests constant. Empty IN-lists are skipped.
 */
export async function prefetchIdentity(
  db: DB,
  tenantId: string | null,
  macs: string[],
  ips: string[],
  hostKeys: string[],
  names: string[] = [],          // specific names of hosts with a private MAC (rule 2-name), lower case
): Promise<IdentityPrefetch> {
  const addrById = new Map<string, IdentityPrefetch['addresses'][number]>()
  const assetById = new Map<string, IdentityPrefetch['assets'][number]>()

  const sel = {
    addressId: assetAddresses.addressId,
    assetId: assetAddresses.assetId,
    networkKey: assetAddresses.networkKey,
    ipAddress: assetAddresses.ipAddress,
    macAddress: assetAddresses.macAddress,
    lastSeen: assetAddresses.lastSeen,
    deviceType: assets.deviceType,
    assetCreatedAt: assets.createdAt,
    osInfo: assets.osInfo,
    hostname: assets.hostname,
    owner: assets.owner,
    hardwareVendor: assets.hardwareVendor,
    assetMac: assets.macAddress,
    source: assets.source,
    deviceTypeSource: assets.deviceTypeSource,
    hostKey: assets.hostKey,
    baselineState: assets.baselineState,
    internetFacingOverride: assets.internetFacingOverride,
    // Only the role is needed from the inventory blob (criticality v2).
    agentRole: sql<string | null>`${assets.endpointInventory}->'os'->>'role'`,
    // Criticality v3: personal data, and the inventory's roles and listening programs (not the whole blob)
    personalData: assets.personalData,
    scoringInventory: sql<unknown>`CASE WHEN ${assets.endpointInventory} IS NULL THEN NULL ELSE json_object(
      'software_roles', json(COALESCE(${assets.endpointInventory}->'software_roles', '[]')),
      'network', json_object('listening', json(COALESCE(${assets.endpointInventory}->'network'->'listening', '[]')))) END`
      .mapWith((v) => (typeof v === 'string' ? JSON.parse(v) : v ?? null)),
    agentManaged: sql<boolean>`(${assets.inventoryCollectedAt} IS NOT NULL)`.mapWith((v) => Number(v) !== 0),
    // The IPv4 addresses its agent's last inventory listed on its cards (addressesToEnd)
    agentIps: sql<string[] | null>`(SELECT json_group_array(ip.value)
      FROM json_each(CASE WHEN json_type(${assets.endpointInventory}, '$.network.interfaces') = 'array'
        THEN ${assets.endpointInventory}->'network'->'interfaces' ELSE '[]' END) nic,
        json_each(nic.value, '$.ipv4') ip
      WHERE json_type(nic.value, '$.ipv4') = 'array')`.mapWith((v) => (typeof v === 'string' ? JSON.parse(v) : v ?? null)),
  }
  const toMs = (v: unknown): number => (v ? new Date(v as string | Date).getTime() : 0)
  const absorb = (r: Record<string, unknown>, asAddress = true) => {
    const addressId = r.addressId as string
    if (asAddress && !addrById.has(addressId)) {
      addrById.set(addressId, {
        addressId,
        assetId: r.assetId as string,
        networkKey: (r.networkKey as string | null) ?? null,
        ipAddress: r.ipAddress as string,
        macAddress: (r.macAddress as string | null) ?? null,
        deviceType: r.deviceType as string,
        lastSeen: toMs(r.lastSeen),
        assetCreatedAt: toMs(r.assetCreatedAt),
      })
    }
    const assetId = r.assetId as string
    if (!assetById.has(assetId)) {
      assetById.set(assetId, {
        assetId,
        deviceType: r.deviceType as string,
        hostKey: (r.hostKey as string | null) ?? null,
        osInfo: (r.osInfo as Record<string, unknown> | null) ?? null,
        hostname: (r.hostname as string | null) ?? null,
        owner: (r.owner as string | null) ?? null,
        hardwareVendor: (r.hardwareVendor as string | null) ?? null,
        macAddress: (r.assetMac as string | null) ?? null,
        source: r.source as string,
        deviceTypeSource: (r.deviceTypeSource as string | null) ?? null,
        hasBaseline: r.baselineState != null,
        baseline: (r.baselineState as AssetBaseline | null) ?? null,
        internetFacingOverride: (r.internetFacingOverride as boolean | null) ?? null,
        agentRole: (r.agentRole as string | null) ?? null,
        personalData: (r.personalData as string | null) ?? null,
        scoringInventory: r.scoringInventory ?? null,
        agentManaged: r.agentManaged === true,
        agentIps: Array.isArray(r.agentIps) ? r.agentIps as string[] : [],
      })
    }
  }
  const tCondAddr = tenantId ? eq(assetAddresses.tenantId, tenantId) : isNull(assetAddresses.tenantId)
  const tCondAsset = tenantId ? eq(assets.tenantId, tenantId) : isNull(assets.tenantId)

  if (macs.length > 0) {
    const rows = await db.select(sel).from(assetAddresses)
      .innerJoin(assets, eq(assets.assetId, assetAddresses.assetId))
      .where(and(tCondAddr, isNull(assetAddresses.endedAt), inJson(assetAddresses.macAddress, macs)))
    for (const r of rows) absorb(r as Record<string, unknown>)
  }
  if (names.length > 0) {
    const rows = await db.select(sel).from(assetAddresses)
      .innerJoin(assets, eq(assets.assetId, assetAddresses.assetId))
      .where(and(tCondAddr, isNull(assetAddresses.endedAt), inJson(sql`lower(${assets.hostname})`, names)))
      .limit(200)
    for (const r of rows) absorb(r as Record<string, unknown>)
  }
  if (ips.length > 0) {
    const rows = await db.select(sel).from(assetAddresses)
      .innerJoin(assets, eq(assets.assetId, assetAddresses.assetId))
      .where(and(tCondAddr, isNull(assetAddresses.endedAt), inJson(assetAddresses.ipAddress, ips)))
    for (const r of rows) absorb(r as Record<string, unknown>)
  }
  if (hostKeys.length > 0) {
    const rows = await db.select(sel).from(assets)
      .innerJoin(assetAddresses, and(eq(assetAddresses.assetId, assets.assetId), isNull(assetAddresses.endedAt)))
      .where(and(tCondAsset, inJson(assets.hostKey, hostKeys)))
    for (const r of rows) absorb(r as Record<string, unknown>)
  }
  // MACs an agent reported for its own machine (rule 1-agent), and MACs a connected tool lists for a device
  // (rule 1-listed, only when nothing else has the MAC), with those assets' current addresses so the planner
  // can update them; an asset a tool listed has none yet, so the join is a left join. Agents always have a tenant.
  const agentMacs: { mac: string; assetId: string }[] = []
  const listedMacs: { mac: string; assetId: string }[] = []
  if (macs.length > 0 && tenantId) {
    const idRows = await db.select({ mac: assetIdentifiers.value, assetId: assetIdentifiers.assetId, source: assetIdentifiers.source })
      .from(assetIdentifiers)
      .where(and(eq(assetIdentifiers.tenantId, tenantId), eq(assetIdentifiers.kind, 'mac'), inJson(assetIdentifiers.value, macs)))
      .orderBy(descPg(assetIdentifiers.lastSeen), ascPg(assetIdentifiers.assetId))
    for (const r of idRows) (r.source === 'integration' ? listedMacs : agentMacs).push({ mac: r.mac, assetId: r.assetId })
    const missing = [...new Set(idRows.map(r => r.assetId))].filter(id => !assetById.has(id))
    if (missing.length > 0) {
      const rows = await db.select({ ...sel, assetId: assets.assetId }).from(assets)
        .leftJoin(assetAddresses, and(eq(assetAddresses.assetId, assets.assetId), isNull(assetAddresses.endedAt)))
        .where(and(tCondAsset, inJson(assets.assetId, missing)))
      for (const r of rows) absorb(r as Record<string, unknown>, r.addressId != null)
    }
  }

  // ENDED addresses with a batch MAC (rule 1-past): the three most recent per MAC. Their
  // assets join the asset state; the rows themselves never count as current.
  const pastMacAddresses: IdentityPrefetch['addresses'] = []
  if (macs.length > 0) {
    const rows = await db.select(sel).from(assetAddresses)
      .innerJoin(assets, eq(assets.assetId, assetAddresses.assetId))
      .where(and(tCondAddr, isNotNull(assetAddresses.endedAt), inJson(assetAddresses.macAddress, macs)))
      .orderBy(descPg(assetAddresses.lastSeen))
      .limit(macs.length * 3)
    const perMac = new Map<string, number>()
    for (const r of rows) {
      const m = r.macAddress as string
      if ((perMac.get(m) ?? 0) >= 3) continue
      perMac.set(m, (perMac.get(m) ?? 0) + 1)
      absorb(r as Record<string, unknown>, false)
      pastMacAddresses.push({
        addressId: r.addressId, assetId: r.assetId, networkKey: r.networkKey ?? null, ipAddress: r.ipAddress,
        macAddress: r.macAddress ?? null, deviceType: r.deviceType, lastSeen: toMs(r.lastSeen), assetCreatedAt: toMs(r.assetCreatedAt),
      })
    }
  }

  return { addresses: [...addrById.values()], assets: [...assetById.values()], agentMacs, listedMacs, pastMacAddresses }
}
