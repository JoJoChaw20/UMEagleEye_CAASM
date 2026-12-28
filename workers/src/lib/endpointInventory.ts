/**
 * Endpoint inventory — PURE helpers (no DB) for POST /agents/:id/inventory.
 *
 * An agent reports the inventory of the machine it runs on. The server must decide
 * which asset that machine is (binding), store the facts, and sync the installed
 * software list. Tested by scripts/endpoint-inventory-demo.ts.
 */
import { addressesToEnd, classifyMac, identityMac, sanitizeHostKey } from './identity'
import { physicalMacs } from './machineIdentity'
import { softwareRoles } from './assetRoles'
import { shrinkObject } from './valueSize'
import { identityConflict, mayOverride, type IdentityFacts, type Strength } from './identityEvidence'

// ── Payload (validated by the route's zod schema) ────────────────
export interface InventorySoftware {
  name: string
  version?: string | null
  publisher?: string | null
  install_date?: string | null
  scope?: string | null
  arch?: string | null
}
export interface InventoryInterface {
  name?: string | null
  mac?: string | null
  physical?: boolean
  virtual?: boolean
  ipv4?: string[]
}
export interface InventoryPayload {
  schema: 1
  platform: string
  collected_at: string
  identity: Record<string, unknown> & { hostname?: string | null; dns_hostname?: string | null }
  hardware?: Record<string, unknown> & { manufacturer?: string | null; form_factor?: string | null }
  os?: Record<string, unknown> & { role?: string | null }
  network: Record<string, unknown> & { primary_ip?: string | null; interfaces: InventoryInterface[]; listening?: unknown[] }
  software: InventorySoftware[]
  [key: string]: unknown
}

// ── Identity evidence ────────────────────────────────────────────
/** Burned-in (global) MACs of the machine's physical NICs. Locally administered,
 *  virtual and shared MACs are excluded: they don't identify one device. */
export function identityMacs(inv: InventoryPayload): string[] {
  return physicalMacs(inv)
}

/** MAC of the NIC that holds the primary IP (what a network scan of that IP sees);
 *  else the first physical global MAC. Locally administered MACs count here, since a
 *  scan on that network sees them too. */
export function primaryMac(inv: InventoryPayload): string | null {
  const primary = inventoryIps(inv)[0]
  for (const nic of inv.network.interfaces ?? []) {
    if (primary && (nic.ipv4 ?? []).includes(primary)) {
      const { mac } = identityMac(nic.mac)      // a shared virtual MAC identifies no machine
      if (mac) return mac
    }
  }
  return identityMacs(inv)[0] ?? null
}

/** The host key the identity resolver would derive from this machine's name. */
export function inventoryHostKey(inv: InventoryPayload): string | null {
  return sanitizeHostKey(inv.identity.hostname ?? null)
}

/** The IPv4 addresses a stored inventory listed on the machine's cards (every card, as
 *  lib/identity.ts prefetchIdentity reads agentIps), for addressesToEnd's ownIps. */
export function agentIpsOf(storedInventory: unknown): string[] {
  const nics = (storedInventory as { network?: { interfaces?: unknown } } | null)?.network?.interfaces
  if (!Array.isArray(nics)) return []
  return nics.flatMap((nic: { ipv4?: unknown }) => Array.isArray(nic?.ipv4) ? nic.ipv4.filter((v): v is string => typeof v === 'string') : [])
}

/** IPv4 addresses of the physical NICs, primary first. The primary is left out when it
 *  sits on a virtual adapter: before the Wi-Fi is up, Windows may route through one (the
 *  GNS3 KM-TEST loopback, 28 Oct: 142.19.0.1), and the machine would move to that address. */
export function inventoryIps(inv: InventoryPayload): string[] {
  const ips: string[] = []
  const primary = inv.network.primary_ip
  const onVirtual = (inv.network.interfaces ?? []).some(nic => (nic.ipv4 ?? []).includes(primary ?? '')
    && (nic.virtual === true || nic.physical === false))
  if (primary && /^\d{1,3}(\.\d{1,3}){3}$/.test(primary) && primary !== '127.0.0.1' && !onVirtual) ips.push(primary)
  for (const nic of inv.network.interfaces ?? []) {
    if (!nic.physical) continue
    for (const ip of nic.ipv4 ?? []) if (!ips.includes(ip) && !ip.startsWith('169.254.')) ips.push(ip)
  }
  return ips
}

/** The machine's other physical cards, one address per network: each card's IPv4 beyond the
 *  primary, with its network key and the card's MAC. A network the primary (or an earlier card)
 *  is already on is skipped: planAgentAddress would read a second IP there as a DHCP change and
 *  end the first. Without these rows a computer with two cards (a lab VM on two subnets) counted
 *  as an agent on both networks but as a device on one only (Network page, 28 Dec). */
export const MAX_EXTRA_CARD_NETWORKS = 8      // a real machine has a handful; the upload stays within D1's statement limit

export function extraCardAddresses(
  inv: InventoryPayload, primaryKey: string | null, keyFor: (ip: string) => string | null,
  limit: number = MAX_EXTRA_CARD_NETWORKS,
): { ip: string; mac: string | null; networkKey: string | null }[] {
  const seen = new Set<string | null>([primaryKey])
  const out: { ip: string; mac: string | null; networkKey: string | null }[] = []
  for (const ip of inventoryIps(inv).slice(1)) {
    if (out.length >= limit) break
    const networkKey = keyFor(ip)
    if (networkKey === null || seen.has(networkKey)) continue
    seen.add(networkKey)
    const nic = (inv.network.interfaces ?? []).find(n => (n.ipv4 ?? []).includes(ip))
    out.push({ ip, mac: nic ? identityMac(nic.mac).mac : null, networkKey })
  }
  return out
}

// ── Binding ──────────────────────────────────────────────────────
export interface BindingCandidate {
  assetId: string
  inMyAssets: boolean
  lastScanned: string | Date | null
  /** Does the asset already have any MAC on record (row or address history)? */
  hasMac: boolean
  /** Hardware UUIDs an agent reported for this asset (none for agentless assets). */
  hardwareUuids?: string[]
  /** OS install ids an agent reported for this asset (MachineGuid, machine-id, phone id hash). */
  osInstallIds?: string[]
  /** Serial numbers recorded for this asset (its agent, later a connected register). */
  serials?: string[]
}
export interface BindingInput {
  /** Asset the agent was bound to last time, if it still exists in the tenant. */
  boundAssetId: string | null
  /** Hardware UUIDs on record for the bound asset. */
  boundHardwareUuids?: string[]
  /** This machine's hardware UUID (placeholders already dropped), if known. */
  hardwareUuid?: string | null
  /** This machine's serial number (placeholders already dropped), if known. */
  serial?: string | null
  /** This machine's OS install id, if known. */
  osInstallId?: string | null
  hardwareUuidMatches?: BindingCandidate[]
  serialMatches?: BindingCandidate[]
  osInstallIdMatches?: BindingCandidate[]
  macMatches: BindingCandidate[]
  /** Assets a cloud connector lists (asset_identifiers kind cloud_mac, source 'integration' ONLY) with one of
   *  this machine's locally administered MACs: an EC2 instance the connector listed before its agent came. */
  cloudMacMatches?: BindingCandidate[]
  hostKeyMatches: BindingCandidate[]
  ipMatches: BindingCandidate[]
}
export type MatchedBy = 'bound' | 'hardware_uuid' | 'serial' | 'os_install_id' | 'mac' | 'cloud_mac' | 'hostname' | 'ip'
export interface BindingDecision { assetId: string; matchedBy: MatchedBy }
export interface BindingResult {
  decision: BindingDecision | null
  /** Assets that matched on OS install id, MAC, hostname or IP but have a different
   *  hardware UUID: a cloned VM (or a replaced mainboard). Never bound; reported. */
  differentHardware: string[]
}

const ts = (v: string | Date | null) => (v ? new Date(v).getTime() : 0)
function best(cands: BindingCandidate[]): BindingCandidate {
  // Prefer the asset the user manages, then the most recently seen one.
  return [...cands].sort((a, b) =>
    (Number(b.inMyAssets) - Number(a.inMyAssets)) || (ts(b.lastScanned) - ts(a.lastScanned)) || a.assetId.localeCompare(b.assetId),
  )[0]!
}
const uniq = (cands: BindingCandidate[]) => [...new Map(cands.map(c => [c.assetId, c])).values()]

/**
 * Which asset is this machine? The evidence standard of lib/identityEvidence.ts, in order:
 *   1. the asset it was bound to before (stable across DHCP and renames);
 *   2. the same hardware UUID (the strongest evidence; survives OS reinstalls);
 *   3. the same serial number (what a register lists; survives a new mainboard on a laptop);
 *   4. the same OS install id (MachineGuid / machine-id / phone id);
 *   5. a physical NIC's global MAC (medium);
 *   6. the same specific hostname, only when exactly one asset has it (weak);
 *   7. the same IP, only when exactly one asset has it AND that asset has no MAC on
 *      record (otherwise a MAC rule would have matched, so a different MAC = a
 *      different device that reused the IP) (weak).
 * Several matches for 2-5 = duplicates: pick the My Assets / most recent one (duplicate
 * review flags the others, since the same key is SAFE evidence there).
 *
 * Conflicts (identityConflict): a candidate whose recorded keys of one kind all differ from
 * this machine's is another device, and only stronger evidence may still join them:
 *  - a different hardware UUID: nothing (a clone keeps the OS install id, hostname and often
 *    the MACs). That includes the bound asset: an agent copied along with its VM must not keep
 *    writing into the original's asset.
 *  - a different serial: only a strong key (a USB dock's MAC moves between laptops).
 *  - a different OS install id: a MAC still joins (a reinstall keeps the cards), a hostname or
 *    IP does not. A phone has no MAC or hardware UUID to send, and its default name is
 *    "Manufacturer Model", so a second phone of the same model would otherwise be written into
 *    the first phone's asset.
 * decision null = no match: the caller creates a new asset.
 */
export function chooseBinding(input: BindingInput): BindingDecision | null {
  return bindMachine(input).decision
}

export function bindMachine(input: BindingInput): BindingResult {
  const hw = input.hardwareUuid ? [input.hardwareUuid] : []
  const self: IdentityFacts = {
    hardwareUuids: hw, serials: input.serial ? [input.serial] : [], osInstallIds: input.osInstallId ? [input.osInstallId] : [],
  }
  const hwConflicts = new Set<string>()
  const allowed = (cands: BindingCandidate[], strength: Strength) => uniq(cands).filter(c => {
    const conflict = identityConflict(self, { hardwareUuids: c.hardwareUuids, serials: c.serials, osInstallIds: c.osInstallIds })
    if (conflict === 'hardware_uuid') hwConflicts.add(c.assetId)
    return mayOverride(conflict, strength)
  })
  const result = (decision: BindingDecision | null): BindingResult => {
    if (decision) hwConflicts.delete(decision.assetId)
    return { decision, differentHardware: [...hwConflicts].sort() }
  }

  if (input.boundAssetId) {
    if (identityConflict({ hardwareUuids: hw }, { hardwareUuids: input.boundHardwareUuids }) === null) {
      return result({ assetId: input.boundAssetId, matchedBy: 'bound' })
    }
    hwConflicts.add(input.boundAssetId)
  }
  const byHw = uniq(input.hardwareUuidMatches ?? [])
  if (byHw.length > 0) return result({ assetId: best(byHw).assetId, matchedBy: 'hardware_uuid' })
  const bySerial = allowed(input.serialMatches ?? [], 'strong')
  if (bySerial.length > 0) return result({ assetId: best(bySerial).assetId, matchedBy: 'serial' })
  const byOs = allowed(input.osInstallIdMatches ?? [], 'strong')
  if (byOs.length > 0) return result({ assetId: best(byOs).assetId, matchedBy: 'os_install_id' })
  const mac = allowed(input.macMatches, 'medium')
  if (mac.length > 0) return result({ assetId: best(mac).assetId, matchedBy: 'mac' })
  // a local MAC proves nothing between two agents; only a connector's listing of it counts, and only when exactly one asset has it
  const cloud = allowed(input.cloudMacMatches ?? [], 'medium')
  if (cloud.length === 1) return result({ assetId: cloud[0]!.assetId, matchedBy: 'cloud_mac' })
  const host = allowed(input.hostKeyMatches, 'weak')
  if (host.length === 1) return result({ assetId: host[0]!.assetId, matchedBy: 'hostname' })
  const ip = allowed(input.ipMatches, 'weak').filter(c => !c.hasMac)
  if (ip.length === 1) return result({ assetId: ip[0]!.assetId, matchedBy: 'ip' })
  return result(null)
}

/** Device type the machine reports about itself (OS role, then chassis). */
export function deviceTypeFor(inv: InventoryPayload): 'server' | 'workstation' | 'mobile' | 'unknown' {
  const role = inv.os?.role
  // A phone or tablet (the Android agent)
  if (inv.platform === 'android' || role === 'mobile' || inv.hardware?.form_factor === 'phone' || inv.hardware?.form_factor === 'tablet') return 'mobile'
  if (role === 'server' || role === 'domain_controller') return 'server'
  const ff = inv.hardware?.form_factor
  if (ff === 'server') return 'server'
  if (role === 'workstation' || ff === 'laptop' || ff === 'desktop') return 'workstation'
  return 'unknown'
}

/**
 * Device type after an inventory. Sources rank manual > agent > auto (scans):
 *  - a manual known type is never changed (the user's choice);
 *  - otherwise a concrete type reported by the machine itself wins and is marked
 *    'agent' ("confirmed by agent"), so later scans can no longer flip it
 *    (see ingest-plan resolveIngestDeviceType);
 *  - 'unknown' from the agent changes nothing.
 */
export function resolveAgentDeviceType(
  existing: { deviceType: string; deviceTypeSource: string | null } | null,
  reported: string,
): { deviceType: string; deviceTypeSource: string; changed: boolean } {
  const cur = existing ?? { deviceType: 'unknown', deviceTypeSource: 'auto' }
  const curSource = cur.deviceTypeSource ?? 'auto'
  const keep = { deviceType: cur.deviceType, deviceTypeSource: curSource, changed: false }
  if (reported === 'unknown') return keep
  if (curSource === 'manual' && cur.deviceType && cur.deviceType !== 'unknown') return keep
  return { deviceType: reported, deviceTypeSource: 'agent', changed: reported !== cur.deviceType || curSource !== 'agent' }
}

// ── Address bookkeeping ──────────────────────────────────────────
export interface AgentAddressRow {
  addressId: string
  assetId: string
  networkKey: string | null
  ipAddress: string
  macAddress: string | null
}
export type AgentAddressOp =
  | { k: 'refresh'; addressId: string; macAddress: string | null; networkKey: string | null }
  | { k: 'end'; addressId: string }
  | { k: 'insert'; networkKey: string | null; ipAddress: string; macAddress: string | null }

/**
 * Keep asset_addresses in step with where the machine says it is, the way scan ingest
 * does for a matched host:
 *  - already at this IP on this network (or an unscoped row with this IP): refresh it
 *    and fill a missing MAC / network;
 *  - otherwise end its old current address on this network (DHCP change), end another
 *    asset's current hold on this (network, IP) (the IP was reused), and insert the new one.
 * Addresses on other networks are left alone, as in scan ingest.
 * `current` = current rows of this asset plus current holders of (networkKey, ip).
 */
export function planAgentAddress(
  assetId: string, ip: string, mac: string | null, networkKey: string | null, current: AgentAddressRow[],
  ownIps: readonly string[] = [],
): AgentAddressOp[] {
  const mine = current.filter(r => r.assetId === assetId)
  const here = mine.find(r => r.ipAddress === ip && (r.networkKey === networkKey || r.networkKey === null))
  // Another device on this network and IP, and this machine's same-MAC addresses on other
  // networks (it moved; not those its cards still hold, `ownIps`): lib/identity.ts
  // addressesToEnd. A new IP on this network also ends this machine's old one (DHCP).
  const ends = new Set(addressesToEnd(current, { assetId, networkKey, ip, mac, keepAddressId: here?.addressId ?? null, ownIps }))
  if (!here && networkKey !== null) for (const r of mine) if (r.networkKey === networkKey) ends.add(r.addressId)
  const ops: AgentAddressOp[] = [...ends].map(addressId => ({ k: 'end' as const, addressId }))
  ops.push(here
    ? { k: 'refresh', addressId: here.addressId, macAddress: here.macAddress ?? mac, networkKey: here.networkKey ?? networkKey }
    : { k: 'insert', networkKey, ipAddress: ip, macAddress: mac })
  return ops
}

// ── Software sync ────────────────────────────────────────────────
export const softwareKey = (s: { name: string; version?: string | null; publisher?: string | null }) =>
  `${s.name.trim().toLowerCase()}|${(s.version ?? '').trim()}|${(s.publisher ?? '').trim().toLowerCase()}`

export interface SoftwareRow { softwareId: string; name: string; version: string | null; publisher: string | null }
export interface SoftwareDiff {
  insert: InventorySoftware[]
  deleteIds: string[]
  unchanged: number
}

/** Rows to insert/delete so the stored list equals the reported one. Duplicates in
 *  either list collapse to one entry per key. */
export function diffSoftware(existing: SoftwareRow[], incoming: InventorySoftware[]): SoftwareDiff {
  const incomingByKey = new Map<string, InventorySoftware>()
  for (const s of incoming) if (s.name?.trim()) incomingByKey.set(softwareKey(s), s)

  const kept = new Set<string>()
  const deleteIds: string[] = []
  for (const row of existing) {
    const key = softwareKey(row)
    if (incomingByKey.has(key) && !kept.has(key)) kept.add(key)
    else deleteIds.push(row.softwareId)          // gone, or a duplicate row
  }
  const insert = [...incomingByKey.entries()].filter(([k]) => !kept.has(k)).map(([, s]) => s)
  return { insert, deleteIds, unchanged: kept.size }
}

// ── What is stored on the asset ──────────────────────────────────
const LIMITS = { listening: 500, interfaces: 64, hotfixes: 200, localAdmins: 100 }

/** The inventory blob stored in assets.endpoint_inventory: everything except the
 *  software list (which has its own table), with list sizes capped. */
export function storedInventoryFull(inv: InventoryPayload): Record<string, unknown> {
  const { software: _software, ...rest } = inv
  const network = { ...inv.network,
    interfaces: (inv.network.interfaces ?? []).slice(0, LIMITS.interfaces),
    listening: (inv.network.listening ?? []).slice(0, LIMITS.listening),
  }
  const patches = inv['patches'] as Record<string, unknown> | undefined
  const security = inv['security'] as Record<string, unknown> | undefined
  return {
    ...rest,
    network,
    ...(patches ? { patches: { ...patches, hotfixes: ((patches['hotfixes'] as unknown[]) ?? []).slice(0, LIMITS.hotfixes) } } : {}),
    ...(security ? { security: { ...security, local_admins: ((security['local_admins'] as unknown[]) ?? []).slice(0, LIMITS.localAdmins) } } : {}),
    software_count: inv.software.length,
    // what the software says the computer is for (lib/assetRoles.ts; criticality v3), kept since the
    // software list itself is in its own table
    software_roles: softwareRoles(inv.software),
  }
}

/**
 * What is stored: one D1 value, 2 MB at most. A bigger inventory loses its longest lists, marked truncated (lib/valueSize.ts);
 * throws ValueTooLarge (the route answers 413) when what identifies the machine is itself too big. Posture and baseline are
 * computed from the full one (storedInventoryFull), never from this: a check that reads "every volume protected" must not
 * see a list cut short.
 */
export function fitInventory(full: Record<string, unknown>): Record<string, unknown> {
  return shrinkObject(full, 'the endpoint inventory', { keep: INVENTORY_KEEP }).value
}

export const storedInventory = (inv: InventoryPayload): Record<string, unknown> => fitInventory(storedInventoryFull(inv))

const INVENTORY_KEEP = ['schema', 'platform', 'collected_at', 'identity', 'software_count', 'software_roles'] as const
