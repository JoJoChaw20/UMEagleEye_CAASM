/**
 * merge.ts — PURE planner for merging duplicate assets into one survivor.
 *
 * Produces an ordered list of operations that the route maps to Drizzle and runs
 * in ONE db.batch (atomic on neon-http — no interactive transactions available).
 * Order matters: end colliding current addresses BEFORE moving them, remap/dedupe
 * relationships, merge fields into the survivor, then delete the losers last.
 *
 * Pure (no DB). Tested by merge.test.ts and identity-demo.ts. Undo: services/mergeJournal.ts.
 */
import { classifyMac } from './identity'
import { FIELD_TRUST, type FieldOrigin, type TrackedField } from './fieldTrust'
export interface MergeAsset {
  assetId: string
  tenantId: string | null
  hostname: string | null
  ipAddress: string | null       // none for a listed-only asset
  macAddress: string | null
  hostKey: string | null
  owner: string | null
  deviceType: string
  deviceTypeSource: string | null
  hardwareVendor: string | null
  osInfo: Record<string, unknown> | null
  criticalityScore: number
  baselineState: Record<string, unknown> | null
  isInternetFacing: boolean
  source: string
  inMyAssets: boolean
  lastScanned: string | Date | null
  createdAt: string | Date | null
  /** Endpoint inventory from an agent on this asset (newest one survives the merge). */
  endpointInventory?: unknown
  inventoryCollectedAt?: string | Date | null
  /** Endpoint posture computed from that inventory (moves with it). */
  postureScore?: number | null
  postureModel?: number | null
  postureAssessedAt?: string | Date | null
  postureChecks?: unknown
  /** Security baseline from that inventory (lib/baseline.ts; moves with it too). */
  securityBaselinePercent?: string | null
  securityBaseline?: unknown
  securityBaselineAt?: string | Date | null
  /** Formula that produced criticalityScore. */
  criticalityModel?: number
  /** What the organisation knows (migration 0053): kept when the survivor has none. */
  serialNumber?: string | null
  model?: string | null
  assetTag?: string | null
  location?: string | null
  department?: string | null
  tags?: string[] | null
  lifecycle?: string | null
  lifecycleAt?: string | Date | null
  fieldOrigin?: Record<string, unknown> | null
  /** What a person said, and what sensors found, that the merge used to drop (plan Part 2.4). */
  personalData?: string | null
  personalDataAt?: string | Date | null
  internetFacingOverride?: boolean | null
  networkLocation?: unknown
  networkDevice?: unknown
  deviceTypeHint?: unknown
  portsSeenAt?: string | Date | null
}
export interface MergeAddress {
  addressId: string
  assetId: string
  networkKey: string | null
  ipAddress: string
  /** multi-NIC: current rows with different global MACs are all kept */
  macAddress?: string | null
  endedAt: string | Date | null
  lastSeen: string | Date | null
  firstSeen: string | Date | null
}
export interface MergeRelationship {
  relationshipId: string
  sourceAssetId: string
  targetAssetId: string
  relationshipType: string
}
export interface MergeTopologyNode { nodeId: string; assetId: string }

export interface MergeRelated {
  addresses: MergeAddress[]
  relationships: MergeRelationship[]
  topologyNodes: MergeTopologyNode[]
}

export type MergeOp =
  | { k: 'endAddress'; addressId: string }
  | { k: 'endAddressAt'; addressId: string; endedAt: string | Date }
  | { k: 'moveAddresses'; loserIds: string[]; survivorId: string }
  | { k: 'moveEvents'; loserIds: string[]; survivorId: string }
  // One device has one "new device" alert: after the move, open copies other than the
  // earliest are closed (the iPad merged from three copies showed three).
  | { k: 'closeDuplicateNewDevice'; survivorId: string }
  | { k: 'moveSboms'; loserIds: string[]; survivorId: string }
  | { k: 'moveDependencies'; loserIds: string[]; survivorId: string }
  // CVE findings move with their alerts; one the survivor already has (same CVE, package and
  // version) stays behind and goes with the loser. The next SBOM folds two alerts of a package.
  | { k: 'moveFindings'; loserIds: string[]; survivorId: string }
  // Installed software describes one machine's current state, so the list of the asset
  // with the newest inventory is kept (moved to the survivor) and the others dropped.
  | { k: 'keepSoftware'; keepAssetId: string; dropAssetIds: string[]; survivorId: string }
  // Machine identifiers move to the survivor; values it already has are dropped first.
  | { k: 'moveIdentifiers'; loserIds: string[]; survivorId: string }
  // An agent bound to a loser now reports into the survivor.
  | { k: 'moveAgentBinding'; loserIds: string[]; survivorId: string }
  // "Seen by" rows: the survivor keeps every source, with the earliest first and latest last sighting
  | { k: 'moveSources'; loserIds: string[]; survivorId: string }
  // Connected tools' records: they now describe the survivor (left unlinked, the next sync would see a
  // record nothing matches and, with "add its devices" on, make the device again)
  | { k: 'moveSourceRecords'; loserIds: string[]; survivorId: string }
  // A network agent's cable links and the breach register's entries name the device: they follow it
  // (on delete they would only lose the link)
  | { k: 'moveNetworkLinks'; loserIds: string[]; survivorId: string }
  | { k: 'moveBreaches'; loserIds: string[]; survivorId: string }
  // The drift history describes the device, so it follows it
  | { k: 'moveDrift'; loserIds: string[]; survivorId: string }
  | { k: 'deleteRelationships'; ids: string[] }
  | { k: 'updateRelationship'; id: string; sourceAssetId: string; targetAssetId: string }
  | { k: 'deleteTopologyNodes'; ids: string[] }
  | { k: 'moveTopologyNode'; nodeId: string; survivorId: string }
  // Reparent any node whose parent_node_id pointed at a node we just deleted, onto the
  // surviving node (never a self-parent; null if there is no surviving node). Set-based,
  // so it fixes children not prefetched here; runs in the same merge batch.
  | { k: 'reparentTopology'; deletedNodeIds: string[]; survivorNodeId: string | null }
  | { k: 'updateAsset'; assetId: string; set: Record<string, unknown> }
  | { k: 'insertAudit'; loserId: string; survivorId: string; snapshot: Record<string, unknown> }
  | { k: 'deleteAssets'; loserIds: string[] }

export interface MergeCounts {
  addressesMoved: number
  addressesEnded: number
  relationshipsMoved: number
  relationshipsDropped: number
  topologyMoved: number
  topologyDropped: number
}
export interface MergePlan {
  ops: MergeOp[]
  mergedFields: Record<string, unknown>
  counts: MergeCounts
}

const ms = (v: string | Date | null | undefined): number => (v ? new Date(v).getTime() : 0)
const isGlobalMac = (mac: string | null | undefined): boolean => !!mac && classifyMac(mac).macClass === 'global'
// personal data: the stricter answer wins (not asked < none < personal < sensitive)
const PD_RANK: Record<string, number> = { none: 1, personal: 2, sensitive: 3 }
const nonEmpty = (v: unknown): boolean => v != null && v !== ''

export function planMerge(survivor: MergeAsset, losers: MergeAsset[], related: MergeRelated, now = new Date()): MergePlan {
  const survivorId = survivor.assetId
  const loserIds = losers.map(l => l.assetId)
  const loserSet = new Set(loserIds)
  const all = [survivor, ...losers]
  const ops: MergeOp[] = []

  // ── Field merge into survivor ──
  const byLatest = [...all].sort((a, b) => ms(b.lastScanned) - ms(a.lastScanned))
  const latest = byLatest[0]!
  const firstNonEmpty = <K extends keyof MergeAsset>(key: K): unknown =>
    nonEmpty(survivor[key]) ? survivor[key] : (all.find(a => nonEmpty(a[key]))?.[key] ?? survivor[key])

  // os_info: shallow merge, later last_scanned wins per key.
  const osByOldest = [...all].sort((a, b) => ms(a.lastScanned) - ms(b.lastScanned))
  const mergedOsInfo = osByOldest.reduce<Record<string, unknown>>((acc, a) => ({ ...acc, ...(a.osInfo ?? {}) }), {})

  // Device type keeps the survivor's source. A manual survivor type wins; else a
  // manual loser type (user-confirmed) is taken over the survivor's auto guess; else a
  // type the machine's own agent reported; else the usual "survivor's non-unknown,
  // else first non-unknown" auto pick. Ranking: manual > agent > auto.
  // (Before this change the merge ignored source entirely and always took the
  // survivor's non-unknown type, then the first non-unknown.)
  let mergedDeviceType: string
  let mergedDeviceTypeSource: string
  const known = (a: MergeAsset) => !!a.deviceType && a.deviceType !== 'unknown'
  if (survivor.deviceTypeSource === 'manual') {
    mergedDeviceType = survivor.deviceType
    mergedDeviceTypeSource = 'manual'
  } else {
    const manualLoser = losers.find(l => l.deviceTypeSource === 'manual' && known(l))
    const agentReported = all.find(a => a.deviceTypeSource === 'agent' && known(a))
    if (manualLoser) {
      mergedDeviceType = manualLoser.deviceType
      mergedDeviceTypeSource = 'manual'
    } else if (agentReported) {
      mergedDeviceType = agentReported.deviceType
      mergedDeviceTypeSource = 'agent'
    } else {
      mergedDeviceType = (survivor.deviceType && survivor.deviceType !== 'unknown')
        ? survivor.deviceType
        : (all.find(a => a.deviceType && a.deviceType !== 'unknown')?.deviceType ?? survivor.deviceType)
      mergedDeviceTypeSource = 'auto'
    }
  }

  const mergedFields: Record<string, unknown> = {
    hostname: firstNonEmpty('hostname') ?? null,
    owner: firstNonEmpty('owner') ?? null,
    hostKey: firstNonEmpty('hostKey') ?? null,
    hardwareVendor: firstNonEmpty('hardwareVendor') ?? null,
    deviceType: mergedDeviceType,
    deviceTypeSource: mergedDeviceTypeSource,
    osInfo: mergedOsInfo,
    baselineState: survivor.baselineState ?? all.find(a => a.baselineState != null)?.baselineState ?? null,
    // source = the latest-scanned asset's observation method. 'manual' only when
    // EVERY merged asset is manual (never scanned); otherwise fall back to the
    // most-recently-scanned non-manual source (byLatest keeps the survivor first on ties).
    source: all.every(a => a.source === 'manual')
      ? 'manual'
      : (byLatest.find(a => a.source !== 'manual')?.source ?? survivor.source),
    // Membership is the OR of survivor + losers: if any was in My Assets, the
    // merged device stays in My Assets.
    inMyAssets: all.some(a => a.inMyAssets),
    isInternetFacing: all.some(a => a.isInternetFacing),
    criticalityScore: Math.max(...all.map(a => a.criticalityScore ?? 0)),
    // The kept (highest) score keeps the formula that produced it.
    criticalityModel: [...all].sort((a, b) => (b.criticalityScore ?? 0) - (a.criticalityScore ?? 0))[0]!.criticalityModel ?? 2,
    lastScanned: byLatest.map(a => a.lastScanned).find(v => v != null) ?? null,
    createdAt: all.map(a => ms(a.createdAt)).filter(n => n > 0).sort((x, y) => x - y).map(n => new Date(n))[0] ?? survivor.createdAt,
    // "latest seen"; a copy that was only listed (no address yet) never blanks the other's
    ipAddress: latest.ipAddress ?? byLatest.find(a => a.ipAddress)?.ipAddress ?? null,
    macAddress: latest.macAddress ?? byLatest.find(a => a.macAddress)?.macAddress ?? null,
    updatedAt: now,
  }
  // What the organisation knows, and the name: from the copy whose source ranks highest for that
  // field (lib/fieldTrust.ts: a person's value over the agent's over a register's over a scan's),
  // the survivor first on a tie; each field's origin follows the value kept. Tags together.
  if (all.some(a => a.fieldOrigin !== undefined || a.serialNumber !== undefined)) {
    const origin: Record<string, unknown> = {}
    const originOf = (a: MergeAsset, field: TrackedField) => (a.fieldOrigin as FieldOrigin | null | undefined)?.[field]
    const rank = (a: MergeAsset, field: TrackedField) => FIELD_TRUST[field][originOf(a, field)?.from ?? 'scan'] ?? 0
    const pick = (col: keyof MergeAsset, field: TrackedField) => {
      const from = all.filter(a => nonEmpty(a[col])).sort((x, y) => rank(y, field) - rank(x, field))[0]   // stable: survivor first
      mergedFields[col] = from ? from[col] : (survivor[col] ?? null)
      const o = from ? originOf(from, field) : undefined
      if (o) origin[field] = o
      return from
    }
    pick('serialNumber', 'serial_number'); pick('model', 'model'); pick('assetTag', 'asset_tag')
    pick('location', 'location'); pick('department', 'department'); pick('hostname', 'hostname'); pick('owner', 'owner')
    mergedFields.tags = [...new Set(all.flatMap(a => a.tags ?? []))]
    if ((mergedFields.tags as string[]).length) origin['tags'] = all.map(a => originOf(a, 'tags')).find(Boolean)
    // Status: the survivor's, unless a copy's was set by a more trusted source (a person retired it)
    const status = [...all].sort((x, y) => rank(y, 'lifecycle') - rank(x, 'lifecycle'))[0]!
    mergedFields.lifecycle = status.lifecycle ?? 'in_use'
    mergedFields.lifecycleAt = status.lifecycleAt ?? null
    if (originOf(status, 'lifecycle')) origin['lifecycle'] = originOf(status, 'lifecycle')
    mergedFields.fieldOrigin = Object.fromEntries(Object.entries(origin).filter(([, v]) => v != null))
  }

  // Personal data: the stricter answer, with when it was given
  if (all.some(a => a.personalData !== undefined)) {
    const strict = [...all].sort((x, y) => (PD_RANK[y.personalData ?? ''] ?? 0) - (PD_RANK[x.personalData ?? ''] ?? 0))[0]!
    mergedFields.personalData = strict.personalData ?? null
    mergedFields.personalDataAt = strict.personalDataAt ?? null
  }
  // Exposure a person confirmed: the survivor's, else a copy's (internet-facing wins a disagreement)
  if (all.some(a => a.internetFacingOverride !== undefined)) {
    const override = survivor.internetFacingOverride ?? (losers.some(l => l.internetFacingOverride === true) ? true
      : losers.some(l => l.internetFacingOverride === false) ? false : null)
    mergedFields.internetFacingOverride = override
    if (override != null) mergedFields.isInternetFacing = override
  }
  // What a network agent read: the newest reading (its seen_at), else the survivor's
  const newestReading = (key: 'networkLocation' | 'networkDevice') => {
    const withIt = all.filter(a => a[key] != null)
    if (!withIt.length) return undefined
    const at = (a: MergeAsset) => ms(((a[key] ?? {}) as { seen_at?: string }).seen_at ?? null)
    return [...withIt].sort((x, y) => at(y) - at(x))[0]![key]
  }
  for (const key of ['networkLocation', 'networkDevice'] as const) {
    const v = newestReading(key)
    if (v !== undefined) mergedFields[key] = v
  }
  if (all.some(a => a.deviceTypeHint != null)) mergedFields.deviceTypeHint = survivor.deviceTypeHint ?? all.find(a => a.deviceTypeHint != null)!.deviceTypeHint
  const portsSeen = all.map(a => ms(a.portsSeenAt)).filter(n => n > 0)
  if (portsSeen.length) mergedFields.portsSeenAt = new Date(Math.max(...portsSeen))
  // The baseline describes the merged device, so its identity fields take the merged
  // values: a survivor whose baseline held another copy's (private) MAC raised a false
  // "MAC address changed" alert at the next drift audit.
  const baseline = mergedFields.baselineState as Record<string, unknown> | null
  if (baseline) {
    mergedFields.baselineState = {
      ...baseline,
      mac_address: mergedFields.macAddress ?? null,
      hostname: mergedFields.hostname ?? null,
      device_type: mergedFields.deviceType,
      is_internet_facing: mergedFields.isInternetFacing,
    }
  }
  // The newest endpoint inventory survives (one machine, so the latest report wins).
  const newestInventory = [...all]
    .filter(a => a.endpointInventory != null)
    .sort((a, b) => ms(b.inventoryCollectedAt) - ms(a.inventoryCollectedAt))[0]
  if (newestInventory) {
    mergedFields.endpointInventory = newestInventory.endpointInventory
    mergedFields.inventoryCollectedAt = newestInventory.inventoryCollectedAt ?? null
    mergedFields.postureScore = newestInventory.postureScore ?? null
    mergedFields.postureModel = newestInventory.postureModel ?? null
    mergedFields.postureAssessedAt = newestInventory.postureAssessedAt ?? null
    mergedFields.postureChecks = newestInventory.postureChecks ?? null
    mergedFields.securityBaselinePercent = newestInventory.securityBaselinePercent ?? null
    mergedFields.securityBaseline = newestInventory.securityBaseline ?? null
    mergedFields.securityBaselineAt = newestInventory.securityBaselineAt ?? null
  }

  // ── Addresses: end colliding current scoped loser rows, then move all loser rows ──
  let addressesEnded = 0
  const endedByCollision = new Set<string>()
  const currentScoped = related.addresses.filter(a => a.endedAt == null && a.networkKey != null)
  const byNetIp = new Map<string, MergeAddress[]>()
  for (const a of currentScoped) {
    const k = `${a.networkKey}|${a.ipAddress}`
    const l = byNetIp.get(k) ?? []; l.push(a); byNetIp.set(k, l)
  }
  for (const group of byNetIp.values()) {
    if (group.length < 2) continue
    const survivorRow = group.find(a => a.assetId === survivorId)
    const keeper = survivorRow ?? [...group].sort((x, y) => ms(y.lastSeen) - ms(x.lastSeen))[0]!
    for (const a of group) {
      if (a.addressId === keeper.addressId) continue
      if (!loserSet.has(a.assetId)) continue   // never end a survivor row
      ops.push({ k: 'endAddress', addressId: a.addressId }); addressesEnded++; endedByCollision.add(a.addressId)
    }
  }
  const addressesMoved = related.addresses.filter(a => loserSet.has(a.assetId)).length
  if (loserIds.length) {
    ops.push({ k: 'moveAddresses', loserIds, survivorId })
    ops.push({ k: 'moveEvents', loserIds, survivorId })
    ops.push({ k: 'closeDuplicateNewDevice', survivorId })
    ops.push({ k: 'moveSboms', loserIds, survivorId })
    ops.push({ k: 'moveDependencies', loserIds, survivorId })
    ops.push({ k: 'moveFindings', loserIds, survivorId })
    // Software: keep the list of the asset whose inventory is newest (else the survivor's).
    const keepAssetId = newestInventory?.assetId ?? survivorId
    ops.push({ k: 'keepSoftware', keepAssetId, dropAssetIds: all.map(a => a.assetId).filter(id => id !== keepAssetId), survivorId })
    ops.push({ k: 'moveIdentifiers', loserIds, survivorId })
    ops.push({ k: 'moveSources', loserIds, survivorId })
    ops.push({ k: 'moveSourceRecords', loserIds, survivorId })
    ops.push({ k: 'moveNetworkLinks', loserIds, survivorId })
    ops.push({ k: 'moveBreaches', loserIds, survivorId })
    ops.push({ k: 'moveDrift', loserIds, survivorId })
    ops.push({ k: 'moveAgentBinding', loserIds, survivorId })
  }

  // After the move, the survivor's current-address set = every still-current row
  // (its own + the moved loser rows, minus the ones just collision-ended). One network
  // card is in one place, so each card keeps exactly ONE current row and the rest end with
  // their own last_seen — otherwise stale "current" rows on networks the device left let the
  // resolver's current-row rules (4/5) attach a different host there later. A card is a
  // global (factory) MAC: a server with two cards keeps both addresses (multi-NIC). Rows with
  // a private, random or no MAC are one group, as before (a phone's random MACs are one card).
  // Ending (not deleting) preserves history; ended rows can't hit the unique index.
  const survivingCurrent = related.addresses.filter(a => a.endedAt == null && !endedByCollision.has(a.addressId))
  const cardOf = (a: MergeAddress) => (isGlobalMac(a.macAddress) ? a.macAddress!.toLowerCase() : '')
  const cards = new Map<string, MergeAddress[]>()
  for (const a of survivingCurrent) cards.set(cardOf(a), [...(cards.get(cardOf(a)) ?? []), a])
  for (const rows of cards.values()) {
    if (rows.length < 2) continue
    const keeper = [...rows].sort((x, y) => {
      const ls = ms(y.lastSeen) - ms(x.lastSeen)
      if (ls !== 0) return ls                                              // latest last_seen
      const sx = x.assetId === survivorId ? 1 : 0, sy = y.assetId === survivorId ? 1 : 0
      if (sx !== sy) return sy - sx                                        // tie → survivor's own row
      const fs = ms(y.firstSeen) - ms(x.firstSeen)
      if (fs !== 0) return fs                                             // then newest first_seen
      return x.addressId < y.addressId ? -1 : x.addressId > y.addressId ? 1 : 0  // then lowest address_id
    })[0]!
    for (const a of rows) {
      if (a.addressId === keeper.addressId) continue
      ops.push({ k: 'endAddressAt', addressId: a.addressId, endedAt: a.lastSeen ?? now })
      addressesEnded++
    }
  }

  // ── Relationships: drop self-loops + duplicates (on survivor edge), remap the rest ──
  const remap = (id: string) => (loserSet.has(id) ? survivorId : id)
  const keyOf = (s: string, t: string, ty: string) => `${s}|${t}|${ty}`
  const kept = new Set<string>()
  const dropIds: string[] = []
  const updates: { id: string; s: string; t: string }[] = []
  // Pass 1: pure survivor edges (no loser endpoint) claim their keys unchanged.
  for (const r of related.relationships) {
    if (loserSet.has(r.sourceAssetId) || loserSet.has(r.targetAssetId)) continue
    if (r.sourceAssetId === survivorId || r.targetAssetId === survivorId) kept.add(keyOf(r.sourceAssetId, r.targetAssetId, r.relationshipType))
  }
  // Pass 2: edges touching a loser — remap, drop self-loops/duplicates.
  for (const r of related.relationships) {
    if (!loserSet.has(r.sourceAssetId) && !loserSet.has(r.targetAssetId)) continue
    const s = remap(r.sourceAssetId), t = remap(r.targetAssetId)
    if (s === t) { dropIds.push(r.relationshipId); continue }         // self-loop
    const key = keyOf(s, t, r.relationshipType)
    if (kept.has(key)) { dropIds.push(r.relationshipId); continue }   // duplicate survivor edge
    kept.add(key)
    updates.push({ id: r.relationshipId, s, t })
  }
  if (dropIds.length) ops.push({ k: 'deleteRelationships', ids: dropIds })
  for (const u of updates) ops.push({ k: 'updateRelationship', id: u.id, sourceAssetId: u.s, targetAssetId: u.t })

  // ── Topology: one node per asset. Keep survivor's; else move one loser node. ──
  // Any node we DELETE must not leave children with a dangling parent_node_id, so we
  // reparent those children onto the surviving node (survivor's own, or the one we
  // moved) in the same batch. parent_node_id has no FK, so this is app-enforced.
  const survivorHasNode = related.topologyNodes.some(n => n.assetId === survivorId)
  const loserNodes = related.topologyNodes.filter(n => loserSet.has(n.assetId))
  let topologyMoved = 0, topologyDropped = 0
  let deletedNodeIds: string[] = []
  let survivorNodeId: string | null = null
  if (survivorHasNode) {
    survivorNodeId = related.topologyNodes.find(n => n.assetId === survivorId)!.nodeId
    if (loserNodes.length) { deletedNodeIds = loserNodes.map(n => n.nodeId); ops.push({ k: 'deleteTopologyNodes', ids: deletedNodeIds }); topologyDropped = loserNodes.length }
  } else if (loserNodes.length) {
    const [keep, ...rest] = loserNodes
    survivorNodeId = keep!.nodeId
    ops.push({ k: 'moveTopologyNode', nodeId: keep!.nodeId, survivorId }); topologyMoved = 1
    if (rest.length) { deletedNodeIds = rest.map(n => n.nodeId); ops.push({ k: 'deleteTopologyNodes', ids: deletedNodeIds }); topologyDropped = rest.length }
  }
  if (deletedNodeIds.length) ops.push({ k: 'reparentTopology', deletedNodeIds, survivorNodeId })

  // ── Survivor field update, audit rows, delete losers (last) ──
  ops.push({ k: 'updateAsset', assetId: survivorId, set: mergedFields })
  for (const l of losers) {
    ops.push({ k: 'insertAudit', loserId: l.assetId, survivorId, snapshot: loserSnapshot(l) })
  }
  if (loserIds.length) ops.push({ k: 'deleteAssets', loserIds })

  return {
    ops,
    mergedFields,
    counts: {
      addressesMoved, addressesEnded,
      relationshipsMoved: updates.length, relationshipsDropped: dropIds.length,
      topologyMoved, topologyDropped,
    },
  }
}

function loserSnapshot(a: MergeAsset): Record<string, unknown> {
  return {
    asset_id: a.assetId, tenant_id: a.tenantId, hostname: a.hostname, ip_address: a.ipAddress,
    mac_address: a.macAddress, host_key: a.hostKey, owner: a.owner, device_type: a.deviceType,
    device_type_source: a.deviceTypeSource, hardware_vendor: a.hardwareVendor, os_info: a.osInfo, criticality_score: a.criticalityScore,
    baseline_state: a.baselineState, is_internet_facing: a.isInternetFacing, source: a.source,
    in_my_assets: a.inMyAssets, last_scanned: a.lastScanned, created_at: a.createdAt,
  }
}
