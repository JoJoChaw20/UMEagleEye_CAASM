/**
 * ingest-plan.ts — PURE, batched identity + write planner for scan ingest.
 *
 * The old path issued ~3 reads + ~3 writes per host, so a 9-host scan blew the
 * Cloudflare "Too many subrequests" limit (50 on Free). This planner takes the
 * whole batch plus prefetched candidate rows (3 queries total, done by the
 * caller) and resolves every host IN MEMORY using the existing matchAsset rules,
 * emitting a flat list of write operations. The caller runs those with db.batch()
 * in chunks, so total subrequests are ~constant regardless of host count.
 *
 * Batch-awareness: a mutable working copy of addresses + assets is updated as each
 * host resolves, so two hosts that resolve to the same new asset, or a host that
 * claims an address another host just ended/created, see each other's results.
 *
 * Pure (no DB, no Hono). Tested by scripts/identity-demo.ts.
 */
import {
  identityMac, sanitizeHostKey, deriveNetworkKey, matchAsset, addressesToEnd, classifyMac, ROTATION_GAP_MS,
  type CandidateAddress, type MatchRuleLabel,
} from './identity'
import { mergeOsInfo } from './osInfo'
import { isGenericHostname, newDeviceSeverity, pickHostname } from './hostnames'
import { ACTIVE_MODEL, scoreAsset, type CriticalityModel } from './rescore'
import { applyHint, deviceTypeHint } from './deviceHints'
import { buildBaseline, type AssetBaseline } from '../services/drift'

// ── Prefetched candidate data (filled by identity.prefetchIdentity) ──
export interface PrefetchAddress {
  addressId: string
  assetId: string
  networkKey: string | null
  ipAddress: string
  macAddress: string | null
  deviceType: string
  lastSeen: number        // epoch ms — tiebreak (desc)
  assetCreatedAt: number  // epoch ms — tiebreak (asc)
}
export interface PrefetchAsset {
  assetId: string
  deviceType: string
  hostKey: string | null
  osInfo: Record<string, unknown> | null
  hostname: string | null
  owner: string | null
  hardwareVendor: string | null
  macAddress: string | null
  source: string
  deviceTypeSource?: string | null           // 'auto' | 'manual'; manual is never changed by a scan
  hasBaseline: boolean
  baseline?: AssetBaseline | null            // to complete a passive-captured baseline
  internetFacingOverride?: boolean | null    // analyst-confirmed exposure wins over inference
  agentRole?: string | null                  // OS role the machine's agent reported (criticality v2)
  personalData?: string | null               // PDPA, as a person marked it (criticality v3)
  scoringInventory?: unknown                 // the inventory's roles and listening programs (criticality v3)
  agentManaged?: boolean                     // has an agent inventory: its main IP/MAC come from that
  agentIps?: string[]                        // the addresses that inventory listed on its cards
}
export interface IdentityPrefetch {
  addresses: PrefetchAddress[]
  assets: PrefetchAsset[]
  /** MACs agents reported for their own machines (rule 1-agent), preferred first. */
  agentMacs?: { mac: string; assetId: string }[]
  /** MACs a connected tool lists for a device (asset_identifiers source 'integration'): rule 1-listed. */
  listedMacs?: { mac: string; assetId: string }[]
  /** ENDED addresses with a MAC in the batch (rule 1-past). Never current: kept out of
   *  `addresses`, and their assets are in `assets`. */
  pastMacAddresses?: PrefetchAddress[]
}

export type DeviceTypeStr = 'server' | 'workstation' | 'network' | 'iot' | 'mobile' | 'unknown'

// ── One host to resolve (caller precomputes deviceType + observedOsInfo) ──
export interface PlanHost {
  ip: string
  rawMac: unknown
  hostname: string | null
  hostKeyRaw: unknown
  deviceType: DeviceTypeStr                  // inferDeviceType + SNMP + LLM fallback
  observedOsInfo: Record<string, unknown>   // buildOsInfo(+snmp), port keys forced for active
  ports: number[]                           // integer ports for the baseline
  hardwareVendor: string | null
  internetFacing: boolean
  isPassive: boolean
  // A network agent's crawl (scan_type snmp): passive-like, but its own source and alert text.
  isNetwork?: boolean
  tenantId: string | null
}

/** The asset source and the new-device alert's source for how a host was seen. */
export function observedBy(host: Pick<PlanHost, 'isPassive' | 'isNetwork'>): {
  source: 'scan_active' | 'scan_passive' | 'scan_network'; event: 'active_scan' | 'passive_scan' | 'network_agent'
} {
  if (host.isNetwork) return { source: 'scan_network', event: 'network_agent' }
  return host.isPassive ? { source: 'scan_passive', event: 'passive_scan' } : { source: 'scan_active', event: 'active_scan' }
}

// ── Emitted write operations (data only; caller maps to Drizzle) ──
export type IngestOp =
  | { k: 'insertAsset'; values: Record<string, unknown> }
  | { k: 'updateAsset'; assetId: string; set: Record<string, unknown> }
  | { k: 'endAddress'; addressId: string }
  | { k: 'insertAddress'; values: Record<string, unknown> }
  | { k: 'updateAddress'; addressId: string; set: Record<string, unknown> }
  | { k: 'insertEvent'; values: Record<string, unknown> }

export interface PlannedHost {
  ip: string
  assetId: string
  rule: MatchRuleLabel
  isNew: boolean
  possibleDuplicateOf: string | null
  ops: IngestOp[]
}
export interface IngestPlan {
  perHost: PlannedHost[]
  upsertedAssetIds: string[]
  statementCount: number
}

interface WorkAddr {
  addressId: string
  assetId: string
  networkKey: string | null
  ipAddress: string
  macAddress: string | null
  deviceType: string
  lastSeen: number
  assetCreatedAt: number
  ended: boolean
}
interface MutAsset {
  assetId: string
  deviceType: string
  hostKey: string | null
  osInfo: Record<string, unknown>
  hostname: string | null
  owner: string | null
  hardwareVendor: string | null
  macAddress: string | null
  source: string
  deviceTypeSource: string | null
  hasBaseline: boolean
  baseline?: AssetBaseline | null
  internetFacingOverride?: boolean | null
  agentRole?: string | null
  personalData?: string | null
  scoringInventory?: unknown
  agentManaged?: boolean
  agentIps?: string[]
}

/**
 * Resolve an asset's device type + its source on a scan ingest (pure).
 *  - A `manual` KNOWN type is NEVER changed by a scan (the user's choice is protected).
 *  - A `manual` UNKNOWN type is not a real choice: the first scan that infers a concrete
 *    (non-unknown) type FILLS it and takes ownership (source → `auto`, so later active
 *    scans can keep correcting it). An unclassified scan leaves it as manual/unknown.
 *  - An `auto`/legacy type is filled from `unknown` by any scan; a KNOWN auto type is
 *    corrected only by an ACTIVE scan that infers a DIFFERENT non-unknown type, so a
 *    passive scan can't flip-flop against an active one. `unknown` never overwrites a
 *    known type. `corrected` marks the known→different-known active case (used to keep
 *    an auto baseline's device_type in step so no false drift is raised).
 */
export function resolveIngestDeviceType(
  existing: { deviceType: string; deviceTypeSource: string | null } | null,
  incoming: string,
  isPassive: boolean,
): { deviceType: string; deviceTypeSource: 'auto' | 'manual' | 'agent'; corrected: boolean } {
  if (!existing) return { deviceType: incoming, deviceTypeSource: 'auto', corrected: false }
  const known = !!existing.deviceType && existing.deviceType !== 'unknown'
  // Reported by the agent running on the machine itself: scans never change it.
  if (existing.deviceTypeSource === 'agent' && known) {
    return { deviceType: existing.deviceType, deviceTypeSource: 'agent', corrected: false }
  }
  if (existing.deviceTypeSource === 'manual') {
    if (known) return { deviceType: existing.deviceType, deviceTypeSource: 'manual', corrected: false }
    // manual + unknown → a concrete scan result fills it and becomes auto; else untouched.
    if (incoming !== 'unknown') return { deviceType: incoming, deviceTypeSource: 'auto', corrected: false }
    return { deviceType: 'unknown', deviceTypeSource: 'manual', corrected: false }
  }
  if (!known) {
    return { deviceType: incoming !== 'unknown' ? incoming : (existing.deviceType || 'unknown'), deviceTypeSource: 'auto', corrected: false }
  }
  if (!isPassive && incoming !== 'unknown' && incoming !== existing.deviceType) {
    return { deviceType: incoming, deviceTypeSource: 'auto', corrected: true }
  }
  return { deviceType: existing.deviceType, deviceTypeSource: 'auto', corrected: false }
}

/** Resolve + plan writes for a whole batch in memory. */
export function planIngest(
  hosts: PlanHost[],
  prefetch: IdentityPrefetch,
  opts?: {
    newId?: () => string; now?: Date; criticalityModel?: CriticalityModel
    /** Network key of an address (lib/networkScope.ts); the /24 around it when absent. */
    networkKeyFor?: (ip: string) => string | null
  },
): IngestPlan {
  const newId = opts?.newId ?? (() => crypto.randomUUID())
  const now = opts?.now ?? new Date()
  const model: CriticalityModel = opts?.criticalityModel ?? ACTIVE_MODEL

  // Working store, seeded from the prefetch. Addresses pre-sorted by the
  // tiebreaker so matchAsset's first-element pick is deterministic; new rows are
  // unshifted (newest last_seen → front).
  const workAddrs: WorkAddr[] = prefetch.addresses
    .map(a => ({ ...a, ended: false }))
    .sort((x, y) => (y.lastSeen - x.lastSeen) || (x.assetCreatedAt - y.assetCreatedAt))
  const assetState = new Map<string, MutAsset>()
  for (const a of prefetch.assets) {
    assetState.set(a.assetId, { ...a, osInfo: a.osInfo ?? {}, deviceTypeSource: a.deviceTypeSource ?? null })
  }

  const perHost: PlannedHost[] = []
  const upsertedAssetIds: string[] = []
  let statementCount = 0

  const addrValues = (addressId: string, assetId: string, networkKey: string | null, ip: string, mac: string | null, tenantId: string | null) => ({
    addressId, assetId, tenantId, networkKey, ipAddress: ip, macAddress: mac, firstSeen: now, lastSeen: now,
  })

  // every MAC in this upload: an old MAC still heard is a second device, not a rotation (rule 2-name)
  const batchMacs = new Set(hosts.map(h => identityMac(h.rawMac).mac).filter((m): m is string => !!m))

  for (const host of hosts) {
    const ops: IngestOp[] = []
    const { mac, macClass } = identityMac(host.rawMac)   // a shared virtual MAC (HSRP/VRRP) identifies nothing
    const hostKey = sanitizeHostKey(host.hostKeyRaw)
    const networkKey = opts?.networkKeyFor ? opts.networkKeyFor(host.ip) : deriveNetworkKey({ ip: host.ip, isManualSource: false })
    const usableMac = macClass === 'global' || macClass === 'local'

    const toCand = (w: WorkAddr): CandidateAddress => ({
      addressId: w.addressId, assetId: w.assetId, networkKey: w.networkKey,
      ipAddress: w.ipAddress, macAddress: w.macAddress,
      assetDeviceType: assetState.get(w.assetId)?.deviceType ?? w.deviceType,
    })

    const macAddresses = (usableMac && mac)
      ? workAddrs.filter(w => !w.ended && w.macAddress === mac).map(toCand)
      : []
    const netIpAddresses = workAddrs
      .filter(w => !w.ended && w.ipAddress === host.ip &&
        (networkKey === null ? w.networkKey === null : (w.networkKey === networkKey || w.networkKey === null)))
      .map(toCand)
    let hostKeyAssetIds: string[] = []
    if (hostKey && networkKey !== null) {
      const ids = new Set<string>()
      for (const w of workAddrs) {
        if (w.ended) continue
        const st = assetState.get(w.assetId)
        if (st?.hostKey === hostKey && (w.networkKey === networkKey || (w.networkKey === null && w.ipAddress === host.ip))) {
          ids.add(w.assetId)
        }
      }
      hostKeyAssetIds = [...ids]
    }

    const agentMacAssetIds = (macClass === 'global' && mac)
      ? [...new Set((prefetch.agentMacs ?? []).filter(m => m.mac === mac).map(m => m.assetId))].filter(id => assetState.has(id))
      : []

    const listedMacAssetIds = (macClass === 'global' && mac)
      ? [...new Set((prefetch.listedMacs ?? []).filter(m => m.mac === mac).map(m => m.assetId))].filter(id => assetState.has(id))
      : []

    const pastMacAddresses = (macClass === 'global' && mac)
      ? (prefetch.pastMacAddresses ?? [])
          .filter(p => p.macAddress === mac && assetState.has(p.assetId))
          .sort((x, y) => (y.lastSeen - x.lastSeen) || (x.assetCreatedAt - y.assetCreatedAt))
          .map(p => ({ addressId: p.addressId, assetId: p.assetId, networkKey: p.networkKey, ipAddress: p.ipAddress,
            macAddress: p.macAddress, assetDeviceType: assetState.get(p.assetId)?.deviceType ?? p.deviceType }))
      : []

    // Rule 2-name (lib/identity.ts): the same specific name on this network, on a device whose
    // own private MAC has gone quiet and is not in this upload.
    const name = host.hostname && !isGenericHostname(host.hostname) ? host.hostname.trim().toLowerCase() : null
    const nameAddresses = (macClass === 'local' && mac && name && networkKey !== null)
      ? workAddrs.filter(w => !w.ended && w.networkKey === networkKey && !!w.macAddress && w.macAddress !== mac
          && classifyMac(w.macAddress).macClass === 'local' && !batchMacs.has(w.macAddress)
          && now.getTime() - w.lastSeen >= ROTATION_GAP_MS
          && assetState.get(w.assetId)?.hostname?.trim().toLowerCase() === name).map(toCand)
      : []

    const decision = matchAsset(
      { macClass, mac, ip: host.ip, hostKey, networkKey },
      { macAddresses, hostKeyAssetIds, netIpAddresses, agentMacAssetIds, pastMacAddresses, nameAddresses, listedMacAssetIds },
    )

    let assetId: string
    let isNew: boolean

    if (decision.assetId) {
      // ── UPDATE matched asset ──
      assetId = decision.assetId
      isNew = false
      const st = assetState.get(assetId)!
      // its ports per address (lib/osInfo.ts rule e): kept for the addresses it still has
      const currentIps = workAddrs.filter((w) => !w.ended && w.assetId === assetId).map((w) => w.ipAddress)
      const merged = mergeOsInfo(st.osInfo, host.observedOsInfo, host.isPassive, { ip: host.ip, currentIps: [...currentIps, host.ip], now }).merged
      // Device type: manual is protected; an auto type may be corrected by an active
      // scan (never a passive one). See resolveIngestDeviceType.
      const dt = resolveIngestDeviceType({ deviceType: st.deviceType, deviceTypeSource: st.deviceTypeSource ?? null }, host.deviceType, host.isPassive)
      // source = last observation method. Membership (in_my_assets) is NEVER
      // changed by ingest, so a rescan no longer needs the old sticky-manual CASE.
      const resolvedSource = observedBy(host).source
      // Fill-only: an empty stored name (e.g. saved from an empty Edit field) counts as
      // missing, and a generic one ("Android") gives way to a specific one (lib/hostnames.ts).
      const newHostname = pickHostname(st.hostname, host.hostname)
      const newMac = mac ?? st.macAddress ?? null
      const newHostKey = st.hostKey ?? hostKey ?? null
      const newVendor = host.hardwareVendor ?? st.hardwareVendor ?? null
      // Classifier v2: a high-confidence hint (the device's own name, Android's DHCP
      // class) fills a type the port/OS rules left unknown; weaker hints are stored only.
      const typeHint = deviceTypeHint({ hostname: host.hostname ?? st.hostname, mac: newMac, vendor: newVendor, osInfo: merged })
      const hinted = applyHint({ deviceType: dt.deviceType, deviceTypeSource: dt.deviceTypeSource }, typeHint)
      const resolvedDeviceType = hinted.deviceType
      const resolvedTypeSource = hinted.deviceTypeSource
      // Analyst-confirmed exposure wins; otherwise the scan's gateway inference
      const exposed = st.internetFacingOverride ?? host.internetFacing
      const crit = scoreAsset({
        deviceType: resolvedDeviceType, deviceTypeSource: resolvedTypeSource, isInternetFacing: exposed,
        internetFacingOverride: st.internetFacingOverride ?? null,
        hostname: host.hostname ?? st.hostname, owner: st.owner ?? null, osInfo: merged, agentRole: st.agentRole ?? null,
        deviceTypeHint: typeHint, personalData: st.personalData ?? null, inventory: st.scoringInventory ?? null,
      }, model)

      const set: Record<string, unknown> = {
        // A computer with an agent keeps the address and MAC its inventory reports: a scan
        // on another of its networks (the GNS3 loopback 142.19.0.1, a VMware adapter) is
        // recorded as one of its addresses, but must not move the asset there (1 Nov).
        ...(st.agentManaged ? {} : { ipAddress: host.ip, macAddress: newMac }),
        hostname: newHostname,
        hostKey: newHostKey,
        hardwareVendor: newVendor,
        osInfo: merged,
        deviceType: resolvedDeviceType,
        deviceTypeSource: resolvedTypeSource,
        deviceTypeHint: typeHint,
        isInternetFacing: exposed,
        criticalityScore: crit,
        criticalityModel: model,
        source: resolvedSource,
        lastScanned: now,
        updatedAt: now,
      }
      let nextBaseline: AssetBaseline | null = st.baseline ?? null
      if (!st.hasBaseline) {
        nextBaseline = buildBaseline({
          ports: host.ports, osInfo: merged, hostname: newHostname, macAddress: newMac,
          isInternetFacing: exposed, deviceType: resolvedDeviceType, autoSet: true,
          portsKnown: !host.isPassive,
        })
        set.baselineState = nextBaseline
      } else if (!host.isPassive && st.baseline) {
        // Complete a baseline captured before ports or SNMP were visible —
        // learning a fact for the first time is not drift.
        const patch: Partial<AssetBaseline> = {}
        if (st.baseline.ports_known === false) {
          patch.ports = host.ports
          patch.ports_known = true
        }
        if (!st.baseline.snmp_sysdescr && typeof merged.snmp_sysdescr === 'string') {
          patch.snmp_sysdescr = merged.snmp_sysdescr
        }
        // An auto device-type correction against an auto-set baseline that still holds
        // the OLD type is not drift — move the baseline with it (same write). If the
        // baseline was user-confirmed (auto_set false) or already differs, leave it and
        // let detectDrift flag the real change.
        if (dt.corrected && st.baseline.auto_set === true && st.baseline.device_type === st.deviceType) {
          patch.device_type = resolvedDeviceType
        }
        if (Object.keys(patch).length > 0) {
          nextBaseline = { ...st.baseline, ...patch }
          set.baselineState = nextBaseline
        }
      }
      // A real name replacing a generic one is classification, not drift: an automatic
      // baseline that still holds the generic name moves with it.
      if (nextBaseline && nextBaseline.auto_set === true && newHostname !== st.hostname
          && isGenericHostname(st.hostname) && nextBaseline.hostname === st.hostname) {
        nextBaseline = { ...nextBaseline, hostname: newHostname }
        set.baselineState = nextBaseline
      }
      // A hint filling an unknown type is classification, not drift: an automatic
      // baseline that still says "unknown" moves with it (also on passive scans).
      if (hinted.changed && nextBaseline && nextBaseline.auto_set === true && nextBaseline.device_type === st.deviceType) {
        nextBaseline = { ...nextBaseline, device_type: resolvedDeviceType }
        set.baselineState = nextBaseline
      }
      ops.push({ k: 'updateAsset', assetId, set })

      // Address bookkeeping — same IP: refresh; IP changed: end + insert; none: insert.
      const matchedId = (decision.rule !== 3 && 'matchedAddressId' in decision) ? decision.matchedAddressId : null
      // The address this sighting refreshes or replaces is the asset's one on THIS network
      // (the same IP first). A MAC match may point at its address on another network (the
      // laptop's lab address while it is at home): that one is ended below, not replaced,
      // else a second current row for this network and IP would break idx_addr_current.
      const onThisNet = (w: WorkAddr) => !w.ended && w.assetId === assetId && (w.networkKey === networkKey || w.networkKey === null)
      let cur = matchedId ? workAddrs.find(w => w.addressId === matchedId && onThisNet(w)) : undefined
      if (!cur) cur = workAddrs.find(w => onThisNet(w) && w.ipAddress === host.ip) ?? workAddrs.find(onThisNet)
      // First end what this sighting replaces (lib/identity.ts addressesToEnd): another
      // device's address on this network and IP, and this device's addresses on other
      // networks with the same MAC. Ends go before the insert (idx_addr_current).
      const keep = cur && cur.ipAddress === host.ip ? cur.addressId : null
      for (const id of addressesToEnd(workAddrs.filter(w => !w.ended), { assetId, networkKey, ip: host.ip, mac, keepAddressId: keep, ownIps: st.agentIps })) {
        if (id === cur?.addressId) continue
        ops.push({ k: 'endAddress', addressId: id })
        const w = workAddrs.find(x => x.addressId === id)
        if (w) w.ended = true
      }
      if (cur && cur.ipAddress === host.ip) {
        const filledMac = cur.macAddress ?? mac ?? null
        const filledNet = cur.networkKey ?? networkKey ?? null
        ops.push({ k: 'updateAddress', addressId: cur.addressId, set: { lastSeen: now, macAddress: filledMac, networkKey: filledNet } })
        cur.macAddress = filledMac; cur.networkKey = filledNet; cur.lastSeen = now.getTime()
      } else {
        if (cur) { ops.push({ k: 'endAddress', addressId: cur.addressId }); cur.ended = true }
        const nid = newId()
        ops.push({ k: 'insertAddress', values: addrValues(nid, assetId, networkKey, host.ip, mac, host.tenantId) })
        workAddrs.unshift({ addressId: nid, assetId, networkKey, ipAddress: host.ip, macAddress: mac, deviceType: resolvedDeviceType, lastSeen: now.getTime(), assetCreatedAt: 0, ended: false })
      }

      assetState.set(assetId, {
        ...st, osInfo: merged, deviceType: resolvedDeviceType, deviceTypeSource: resolvedTypeSource, hostKey: newHostKey,
        hardwareVendor: newVendor, source: resolvedSource, hasBaseline: true,
        hostname: newHostname, macAddress: newMac, baseline: nextBaseline,
      })
    } else {
      // ── CREATE new asset (rule 5 / 6 / 1-possible-duplicate) ──
      assetId = newId()
      isNew = true
      const merged = mergeOsInfo(null, host.observedOsInfo, host.isPassive, { ip: host.ip, now }).merged
      const typeHint = deviceTypeHint({ hostname: host.hostname, mac, vendor: host.hardwareVendor, osInfo: merged })
      const createdType = applyHint({ deviceType: host.deviceType, deviceTypeSource: 'auto' }, typeHint).deviceType
      const crit = scoreAsset({
        deviceType: createdType, deviceTypeSource: 'auto', isInternetFacing: host.internetFacing,
        hostname: host.hostname, owner: null, osInfo: merged, deviceTypeHint: typeHint,
      }, model)
      const baseline = buildBaseline({
        ports: host.ports, osInfo: merged, hostname: host.hostname ?? null, macAddress: mac ?? null,
        isInternetFacing: host.internetFacing, deviceType: createdType, autoSet: true,
        // A passive first sighting sees no ports; the first active scan fills
        // them in instead of raising "port opened" for every service.
        portsKnown: !host.isPassive,
      })
      const source = observedBy(host).source

      // rule 5: end the reused-IP address first (order: end before inserts).
      if (decision.rule === 5) {
        ops.push({ k: 'endAddress', addressId: decision.endAddressId })
        const w = workAddrs.find(x => !x.ended && x.addressId === decision.endAddressId)
        if (w) w.ended = true
      }
      ops.push({ k: 'insertAsset', values: {
        assetId, tenantId: host.tenantId, ipAddress: host.ip, hostname: host.hostname ?? null,
        macAddress: mac ?? null, hostKey: hostKey ?? null, hardwareVendor: host.hardwareVendor ?? null,
        deviceType: createdType, deviceTypeSource: 'auto', deviceTypeHint: typeHint, osInfo: merged, isInternetFacing: host.internetFacing,
        criticalityScore: crit, criticalityModel: model, baselineState: baseline, source, inMyAssets: false,
        lastScanned: now, createdAt: now, updatedAt: now,
      } })
      const nid = newId()
      ops.push({ k: 'insertAddress', values: addrValues(nid, assetId, networkKey, host.ip, mac, host.tenantId) })
      ops.push({ k: 'insertEvent', values: {
        assetId, eventType: 'new_device', severity: newDeviceSeverity({ internetFacing: host.internetFacing, mac, hostname: host.hostname }),
        details: { ip: host.ip, mac: mac ?? null, hostname: host.hostname ?? null, source: observedBy(host).event },
      } })

      assetState.set(assetId, {
        assetId, deviceType: createdType, deviceTypeSource: 'auto', hostKey, osInfo: merged, hostname: host.hostname ?? null,
        owner: null, hardwareVendor: host.hardwareVendor ?? null, macAddress: mac ?? null, source, hasBaseline: true,
        baseline, internetFacingOverride: null,
      })
      workAddrs.unshift({ addressId: nid, assetId, networkKey, ipAddress: host.ip, macAddress: mac, deviceType: createdType, lastSeen: now.getTime(), assetCreatedAt: now.getTime(), ended: false })
    }

    const possibleDuplicateOf = decision.rule === '1-possible-duplicate' ? decision.possibleDuplicateOf : null
    perHost.push({ ip: host.ip, assetId, rule: decision.rule, isNew, possibleDuplicateOf, ops })
    upsertedAssetIds.push(assetId)
    statementCount += ops.length
  }

  return { perHost, upsertedAssetIds, statementCount }
}

export interface PlanChunk { hosts: PlannedHost[]; ops: IngestOp[] }

/**
 * Group planned hosts into chunks of at most `maxStatements` operations WITHOUT
 * splitting a single host's ops across chunks (so a failed chunk maps to a known
 * host set for the slow-path retry). Each chunk → one db.batch → one subrequest.
 */
export function chunkPlan(perHost: PlannedHost[], maxStatements: number): PlanChunk[] {
  const chunks: PlanChunk[] = []
  let cur: PlanChunk = { hosts: [], ops: [] }
  for (const ph of perHost) {
    if (ph.ops.length === 0) { cur.hosts.push(ph); continue }
    if (cur.ops.length > 0 && cur.ops.length + ph.ops.length > maxStatements) {
      chunks.push(cur); cur = { hosts: [], ops: [] }
    }
    cur.hosts.push(ph)
    cur.ops.push(...ph.ops)
  }
  if (cur.ops.length > 0 || cur.hosts.length > 0) chunks.push(cur)
  return chunks
}
