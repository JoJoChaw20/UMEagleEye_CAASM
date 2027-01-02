import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { eq, and, or, ne, isNull, inArray, sql, getTableColumns, type SQL, type SQLWrapper } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { ascPg, chunkFor, ciLike, descPg, inJson, isoShift, jsonList } from '../db/d1Sql'
import { isUniqueViolation } from '../lib/fkViolation'
import { agentLiveness } from '../lib/agentLiveness'
import { audit } from '../services/audit'
import { refreshRelationshipsLater } from '../services/relationshipRefresh'
import { assetDrift, assetMerges, breachRegister, networkLinks, sourceRecords } from '../db/schema.d1'
import { assets, assetAddresses, assetIdentifiers, assetSoftware, assetSources, scanResults, agents, events, sboms, dependencies, assetRelationships, topologyNodes, auditLogs, duplicateDismissals, users, cveFindings, integrations } from '../db/schema.d1'
import { closeReviewedNewDevices, closeOutOfServiceAlerts } from '../services/alertHygiene'
import { refreshCveAlertScores } from '../services/alertScores'
import { ACTIVE_MODEL, agentRoleOf, rescoreAssets, scoreAsset, scoreDetail, scoreInputOf } from '../lib/rescore'
import { matchedRowFields } from '../lib/csvImport'
import { MAX_FILE_BYTES } from '../lib/spreadsheet'
import { originPatch, type TrackedField } from '../lib/fieldTrust'
import { ARCHIVE_KEEP_DAYS, LIFECYCLES, STALE_DAYS, archivedSql, inService, inServiceValue, isArchived, isLifecycle, lastSeenExpr, outOfService } from '../lib/assetLifecycle'
import { isSourceKind } from '../lib/assetSources'
import { normalizeSerial } from '../lib/identityEvidence'
import { recordSources, seenByOf } from '../services/assetSources'
import { postureColumns } from '../lib/endpointPosture'
import { baselineColumns, readBaseline, type StoredBaseline } from '../lib/baseline'
import { tenantTarget } from '../services/securityBaseline'
import { PERSONAL_DATA_VALUES, personalDataReasons } from '../lib/personalData'
import { removableMediaState } from '../lib/removableMedia'
import { clearFrameworkCache } from '../services/frameworkMeasures'
import { automaticDeviceType } from '../lib/deviceClassify'
import { planScanLogPurge } from '../lib/scanLog'
import type { DeviceTypeHint } from '../lib/deviceHints'
import { identify } from '../lib/identification'
import { AI_MAX_HOSTS, identifyHosts } from '../services/aiIdentify'
import { normalizeMac } from '../lib/mac'
import { sbomObjectKey } from '../lib/sbomStore'
import { matchIocs } from '../services/iocMatch'
import { computeMatches, matchRank, looksMacFragment, type AddrRow, type MatchAsset } from '../lib/addressSearch'
import { classifyMac, identityMac, manualAddressTarget, manualIpCandidates, matchAsset, prefetchIdentity, resolveAssetIdentity, type CandidateAddress } from '../lib/identity'
import { findDuplicateGroups, pairKey, type DupAsset, type DupAddress, type DupDismissal, type DupIdentifier } from '../lib/duplicates'
import { planMerge, type MergeAsset, type MergeOp, type MergeRelated } from '../lib/merge'
import { baselineDiff, buildBaseline, buildManualBaseline, extractPorts, extractOsVersion, mergeBaselineFields, portsKnownFor, type AssetBaseline } from '../services/drift'
import { jobRefusal } from '../lib/agentPolicy'
import { agentPolicy } from '../services/agentPolicy'
import { SOURCE_CHECKS, type SourceCheck } from '../lib/sourceChecks'
import { RMIT_GROUPS, RMIT_ISSUE } from '../lib/rmitMap'
import { sourceCheckSql, sourceChips, syncRetiredAlerts } from '../services/sourceChecks'
import { coverageFindings, findingSql } from '../services/coverageFindings'
import { journalStatements, readJournal, undoMerge } from '../services/mergeJournal'
import { ValueTooLarge } from '../lib/valueSize'
import { MERGE_UNDO_DAYS, reasonOk, undoRefusal } from '../lib/mergeUndo'
import { LEVEL_SCORE, importanceLevel, isImportanceLevel } from '../lib/importance'
import { isAssetFinding } from '../lib/coverageFindings'

const app = new Hono<{ Bindings: Env }>()


/** An asset's IP or hostname changed: match it against threat intel (best effort). */
async function rematch(db: ReturnType<typeof getDb>, assetId: string): Promise<void> {
  try {
    await matchIocs(db, { assetId })
  } catch (err) {
    console.error('assets: threat-intel matching failed:', err)
  }
}

// Map a pure MergeOp to the Drizzle statement(s) for one db.batch. userId/tenantId are
// supplied here (the pure planner has no request context).
export function mergeOpToStmts(db: ReturnType<typeof getDb>, op: MergeOp, ctx: { userId: string; tenantId: string | null }): unknown[] {
  switch (op.k) {
    case 'keepSoftware': return [
      db.delete(assetSoftware).where(inJson(assetSoftware.assetId, op.dropAssetIds)),
      ...(op.keepAssetId !== op.survivorId
        ? [db.update(assetSoftware).set({ assetId: op.survivorId }).where(eq(assetSoftware.assetId, op.keepAssetId))]
        : []),
    ]
    case 'moveSourceRecords': return [
      db.update(sourceRecords).set({ assetId: op.survivorId }).where(inJson(sourceRecords.assetId, op.loserIds)),
    ]
    // "Seen by": the survivor keeps every source of the copies. A source both have takes the earliest
    // first and latest last sighting; the copies' duplicate rows go, the rest move over.
    case 'moveSources': {
      const sameSource = (alias: string) => sql.raw(`${alias}.source_kind = "asset_sources"."source_kind" AND ${alias}.source_ref = "asset_sources"."source_ref"`)
      return [
        db.update(assetSources).set({
          firstSeen: sql`min("asset_sources"."first_seen", (SELECT min(l.first_seen) FROM asset_sources l WHERE l.asset_id IN ${jsonList(op.loserIds)} AND ${sameSource('l')}))`,
          lastSeen: sql`max("asset_sources"."last_seen", (SELECT max(l.last_seen) FROM asset_sources l WHERE l.asset_id IN ${jsonList(op.loserIds)} AND ${sameSource('l')}))`,
        }).where(and(eq(assetSources.assetId, op.survivorId),
          sql`EXISTS (SELECT 1 FROM asset_sources l WHERE l.asset_id IN ${jsonList(op.loserIds)} AND ${sameSource('l')})`)),
        db.delete(assetSources).where(and(inJson(assetSources.assetId, op.loserIds), sql`EXISTS (SELECT 1 FROM asset_sources b
          WHERE ${sameSource('b')} AND (b.asset_id = ${op.survivorId} OR (b.asset_id IN ${jsonList(op.loserIds)} AND b.asset_id < "asset_sources"."asset_id")))`)),
        db.update(assetSources).set({ assetId: op.survivorId }).where(inJson(assetSources.assetId, op.loserIds)),
      ]
    }
    // Drop loser rows whose (kind, value) the survivor (or an earlier loser row) already
    // has, so the move cannot hit the (asset, kind, value) unique index.
    case 'moveIdentifiers': return [
      db.delete(assetIdentifiers).where(and(
        inJson(assetIdentifiers.assetId, op.loserIds),
        sql`EXISTS (SELECT 1 FROM ${assetIdentifiers} b WHERE b.kind = ${assetIdentifiers.kind} AND b.value = ${assetIdentifiers.value}
          AND b.identifier_id <> ${assetIdentifiers.identifierId}
          AND (b.asset_id = ${op.survivorId} OR (b.asset_id IN ${jsonList(op.loserIds)} AND b.identifier_id < ${assetIdentifiers.identifierId})))`,
      )),
      db.update(assetIdentifiers).set({ assetId: op.survivorId }).where(inJson(assetIdentifiers.assetId, op.loserIds)),
    ]
    case 'moveAgentBinding': return [
      db.update(agents).set({ hostAssetId: op.survivorId }).where(inJson(agents.hostAssetId, op.loserIds)),
    ]
    case 'moveNetworkLinks': return [
      db.update(networkLinks).set({ aAssetId: op.survivorId }).where(inJson(networkLinks.aAssetId, op.loserIds)),
      db.update(networkLinks).set({ bAssetId: op.survivorId }).where(inJson(networkLinks.bAssetId, op.loserIds)),
    ]
    case 'moveBreaches': return [
      db.update(breachRegister).set({ assetId: op.survivorId }).where(inJson(breachRegister.assetId, op.loserIds)),
    ]
    case 'moveDrift': return [
      db.update(assetDrift).set({ assetId: op.survivorId }).where(inJson(assetDrift.assetId, op.loserIds)),
    ]
    default: return [mergeOpToStmt(db, op, ctx)]
  }
}

function mergeOpToStmt(db: ReturnType<typeof getDb>, op: Exclude<MergeOp, { k: 'keepSoftware' | 'moveIdentifiers' | 'moveAgentBinding' | 'moveSourceRecords' | 'moveSources' | 'moveNetworkLinks' | 'moveBreaches' | 'moveDrift' }>, ctx: { userId: string; tenantId: string | null }): unknown {
  switch (op.k) {
    case 'endAddress':        return db.update(assetAddresses).set({ endedAt: new Date() }).where(eq(assetAddresses.addressId, op.addressId))
    case 'endAddressAt':      return db.update(assetAddresses).set({ endedAt: new Date(op.endedAt) }).where(eq(assetAddresses.addressId, op.addressId))
    case 'moveAddresses':     return db.update(assetAddresses).set({ assetId: op.survivorId }).where(inJson(assetAddresses.assetId, op.loserIds))
    case 'moveEvents':        return db.update(events).set({ assetId: op.survivorId }).where(inJson(events.assetId, op.loserIds))
    case 'closeDuplicateNewDevice': return db.update(events).set({
      status: 'resolved', resolvedAt: new Date(), updatedAt: new Date(),
      resolutionNote: 'Merged: this device already has an earlier new-device alert',
    }).where(and(
      eq(events.assetId, op.survivorId), eq(events.eventType, 'new_device'), inJson(events.status, ['open', 'in_progress']),
      sql`${events.eventId} <> (SELECT e2.event_id FROM events e2 WHERE e2.asset_id = ${op.survivorId}
            AND e2.event_type = 'new_device' ORDER BY e2.timestamp ASC, e2.event_id ASC LIMIT 1)`,
    ))
    case 'moveSboms':         return db.update(sboms).set({ assetId: op.survivorId }).where(inJson(sboms.assetId, op.loserIds))
    case 'moveDependencies':  return db.update(dependencies).set({ assetId: op.survivorId }).where(inJson(dependencies.assetId, op.loserIds))
    case 'moveFindings':      return db.update(cveFindings).set({ assetId: op.survivorId }).where(and(
      inJson(cveFindings.assetId, op.loserIds),
      sql`NOT EXISTS (SELECT 1 FROM cve_findings s WHERE s.asset_id = ${op.survivorId} AND s.cve_id = ${cveFindings.cveId}
        AND s.package_name = ${cveFindings.packageName} AND s.package_version = ${cveFindings.packageVersion})`,
    ))
    case 'deleteRelationships': return db.delete(assetRelationships).where(inJson(assetRelationships.relationshipId, op.ids))
    case 'updateRelationship': return db.update(assetRelationships).set({ sourceAssetId: op.sourceAssetId, targetAssetId: op.targetAssetId }).where(eq(assetRelationships.relationshipId, op.id))
    case 'deleteTopologyNodes': return db.delete(topologyNodes).where(inJson(topologyNodes.nodeId, op.ids))
    case 'moveTopologyNode':  return db.update(topologyNodes).set({ assetId: op.survivorId }).where(eq(topologyNodes.nodeId, op.nodeId))
    // Reparent children of deleted nodes onto the surviving node. CASE prevents making
    // the surviving node its own parent; null when there is no surviving node.
    case 'reparentTopology':  return db.update(topologyNodes).set({
      parentNodeId: op.survivorNodeId
        ? sql`CASE WHEN ${topologyNodes.nodeId} = ${op.survivorNodeId} THEN NULL ELSE ${op.survivorNodeId} END`
        : sql`NULL`,
    }).where(inJson(topologyNodes.parentNodeId, op.deletedNodeIds))
    case 'updateAsset':       return db.update(assets).set(op.set as Partial<typeof assets.$inferInsert>).where(eq(assets.assetId, op.assetId))
    case 'insertAudit':       return db.insert(auditLogs).values({ userId: ctx.userId, tenantId: ctx.tenantId, actionType: 'asset.merge', targetEntity: op.loserId, previousState: op.snapshot, newState: { survivor_id: op.survivorId } })
    case 'deleteAssets':      return db.delete(assets).where(inJson(assets.assetId, op.loserIds))
  }
}

// Record/refresh an asset's current address for the manual write paths (POST,
// PATCH, CSV import), by lib/identity.ts manualAddressTarget: the address it already
// has at that IP is refreshed; else its typed-in (unscoped) address moves to the IP;
// else a new unscoped row is inserted. An address a scan or agent recorded on a
// network is never moved by hand. Never clears a stored MAC.
async function recordManualAddress(
  db: ReturnType<typeof getDb>,
  p: { assetId: string; tenantId: string | null; ip: string; mac: string | null },
): Promise<void> {
  const now = new Date()
  const rows = await db
    .select({ addressId: assetAddresses.addressId, networkKey: assetAddresses.networkKey, ipAddress: assetAddresses.ipAddress, macAddress: assetAddresses.macAddress })
    .from(assetAddresses)
    .where(and(eq(assetAddresses.assetId, p.assetId), isNull(assetAddresses.endedAt)))
    
    .orderBy(descPg(assetAddresses.lastSeen))
  const target = manualAddressTarget(rows, p.ip)
  const current = target.addressId ? rows.find(r => r.addressId === target.addressId) : undefined
  if (current) {
    await db.update(assetAddresses).set({
      ipAddress: p.ip, lastSeen: now, macAddress: current.macAddress ?? p.mac ?? null,
    }).where(eq(assetAddresses.addressId, current.addressId))
  } else {
    await db.insert(assetAddresses).values({
      assetId: p.assetId, tenantId: p.tenantId, networkKey: null,
      ipAddress: p.ip, macAddress: p.mac ?? null, firstSeen: now, lastSeen: now,
    })
  }
}


// ── GET / ────────────────────────────────────────────────────────
app.get('/', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)

    const page = Math.max(1, parseInt(c.req.query('page') ?? '1'))
    const limit = Math.min(200, Math.max(1, parseInt(c.req.query('limit') ?? '50')))
    const offset = (page - 1) * limit
    const device_type = c.req.query('device_type')
    const hostname = c.req.query('hostname')
    const search = c.req.query('search')
    const source = c.req.query('source')
    const inMyAssetsParam = c.req.query('in_my_assets')
    const tenant_id_param = c.req.query('tenant_id')
    const assetIdParam = c.req.query('asset_id')
    const gap = c.req.query('gap')
    const portParam = c.req.query('port')

    const conditions = []

    if (user.role !== 'superadmin') {
      if (user.tenantId) {
        conditions.push(eq(assets.tenantId, user.tenantId))
      }
    } else if (tenant_id_param) {
      conditions.push(eq(assets.tenantId, tenant_id_param))
    }

    // Kept apart from `conditions`: the chip counts (counts=1) leave out their own filter
    const typeCond = device_type
      ? eq(assets.deviceType, device_type as 'server' | 'workstation' | 'network' | 'iot' | 'mobile' | 'unknown')
      : undefined

    if (hostname) {
      conditions.push(ciLike(assets.hostname, `%${hostname}%`))
    }

    // Tenant scope applied to the address-history EXISTS (keeps tenant isolation on
    // every subquery, and lets the (tenant_id, mac_address) index help MAC lookups).
    const tenantScopeId = user.role !== 'superadmin' ? (user.tenantId ?? null) : (tenant_id_param ?? null)

    // Build a MAC match on a column: a full term → exact normalized equality; a MAC
    // fragment → separator-insensitive contains; otherwise null (term can't be a MAC).
    const normMac = search ? normalizeMac(search) : null
    const macFrag = (search && looksMacFragment(search)) ? search.toLowerCase().replace(/[:.\-]/g, '') : null
    const macColMatch = (col: SQLWrapper): SQL | null => {
      if (normMac) return sql`${col} = ${normMac}`
      if (macFrag && /^[0-9a-f]+$/.test(macFrag) && macFrag.length >= 2)
        return ciLike(sql`replace(replace(replace(lower(${col}), ':', ''), '-', ''), '.', '')`, '%' + macFrag + '%')
      return null
    }

    // Search matches hostname, hardware vendor, current IP, current MAC (asset row)
    // OR any historical address (current/ended) in asset_addresses — so an old IP/MAC
    // still finds the device. EXISTS (not JOIN) keeps asset rows unique. rowFieldMatch
    // also drives the ordering CASE below, so vendor hits rank with current matches.
    let rowFieldMatch: SQL | undefined
    if (search) {
      const likeT = `%${search}%`
      const rowConds: SQL[] = [
        ciLike(assets.hostname, likeT),
        ciLike(assets.hardwareVendor, likeT),
        ciLike(assets.ipAddress, likeT),
        // what the organisation knows: serial, asset tag, model, location, department, owner
        ciLike(assets.serialNumber, likeT),
        ciLike(assets.assetTag, likeT),
        ciLike(assets.model, likeT),
        ciLike(assets.location, likeT),
        ciLike(assets.department, likeT),
        ciLike(assets.owner, likeT),
      ]
      const assetMac = macColMatch(assets.macAddress); if (assetMac) rowConds.push(assetMac)
      rowFieldMatch = or(...rowConds)!

      const aaMac = macColMatch(sql`aa.mac_address`)
      const addrMatch = aaMac ? sql`(${ciLike(sql`aa.ip_address`, likeT)} OR ${aaMac})` : ciLike(sql`aa.ip_address`, likeT)
      const tenantScope = tenantScopeId ? sql` AND aa.tenant_id = ${tenantScopeId}` : sql``
      const addrExists = sql`EXISTS (SELECT 1 FROM ${assetAddresses} aa WHERE aa.asset_id = ${assets.assetId}${tenantScope} AND ${addrMatch})`

      conditions.push(or(rowFieldMatch, addrExists)!)
    }

    // Exact asset (deep links from the dashboard / alert drawer)
    if (assetIdParam && z.string().uuid().safeParse(assetIdParam).success) {
      conditions.push(eq(assets.assetId, assetIdParam))
    }

    if (c.req.query('internet_facing') === 'true') conditions.push(eq(assets.isInternetFacing, true))

    // Hosts with this port open in their latest scan (ports stored as 22 or "22/tcp")
    if (portParam && /^\d{1,5}$/.test(portParam)) {
      conditions.push(sql`json_type(${assets.osInfo}->'ports') = 'array' AND EXISTS (
        SELECT 1 FROM json_each(${assets.osInfo}->'ports') p
        WHERE CASE WHEN instr(p.value, '/') > 0 THEN substr(p.value, 1, instr(p.value, '/') - 1) ELSE CAST(p.value AS TEXT) END = ${portParam})`)
    }

    // Coverage gaps — same rules as the dashboard's hygiene cards, so the
    // card count equals the list it opens.
    const weekAgo = new Date(Date.now() - 7 * 86400000).toISOString()
    if (gap === 'new_7d') {
      conditions.push(sql`${assets.source} <> 'manual' AND ${assets.createdAt} >= ${weekAgo}`)
    } else if (gap === 'unidentified') {
      conditions.push(sql`(${assets.deviceType} = 'unknown'
        OR (COALESCE(${assets.hardwareVendor}, '') = '' AND COALESCE(${assets.hostname}, '') = ''))`)
    } else if (gap === 'stale') {
      // "Not seen for 30 days": the one Last seen (newest sensor sighting, lib/assetLifecycle.ts)
      const staleSince = new Date(Date.now() - STALE_DAYS * 86400000).toISOString()
      conditions.push(sql`${assets.source} <> 'manual' AND (${lastSeenExpr()} IS NULL OR ${lastSeenExpr()} < ${staleSince})`)
    } else if (gap === 'no_sbom') {
      conditions.push(sql`${assets.deviceType} IN ('server', 'workstation')
        AND NOT EXISTS (SELECT 1 FROM ${sboms} WHERE ${sboms.assetId} = ${assets.assetId})`)
    } else if (gap === 'no_agent') {
      // Servers and PCs no agent reports for: their posture is unassessed.
      conditions.push(sql`${assets.deviceType} IN ('server', 'workstation') AND ${assets.endpointInventory} IS NULL`)
    } else if (gap === 'no_snmp') {
      // Network devices without SNMP management: no SNMP system description (dashboard snmp_managed)
      conditions.push(sql`${assets.deviceType} = 'network'
        AND COALESCE(json_type(${assets.osInfo}, '$.snmp_sysdescr'), '') <> 'text'`)
    } else if (gap === 'owner') {
      conditions.push(sql`NULLIF(trim(${assets.owner}), '') IS NULL`)
    } else if (gap === 'posture_issues' || gap === 'settings_issues') {
      // Security settings below standard (lib/coverage.ts settingsIssue): a computer below its tenant's
      // security-baseline target; without a baseline (a phone, an older agent), a failed posture check.
      conditions.push(sql`CASE WHEN ${assets.securityBaselinePercent} IS NOT NULL
        THEN ${assets.securityBaselinePercent} < (SELECT t.security_baseline_target FROM tenants t WHERE t.tenant_id = "assets"."tenant_id")
        ELSE EXISTS (SELECT 1 FROM json_each(${assets.postureChecks}) pc WHERE json_extract(pc.value, '$.state') = 'bad') END`)
    }

    // PDPA: assets a person marked as holding personal data (the Frameworks page's PDPA rows link here)
    const personalDataParam = c.req.query('personal_data')
    if (personalDataParam === 'marked') conditions.push(inJson(assets.personalData, ['personal', 'sensitive']))
    else if (personalDataParam === 'sensitive') conditions.push(eq(assets.personalData, 'sensitive'))

    // Cross-checks with connected tools (services/sourceChecks.ts): the same SQL as the dashboard counts.
    const sourceCheck = c.req.query('source_check')
    const checkCond = sourceCheck && (SOURCE_CHECKS as readonly string[]).includes(sourceCheck)
      ? sourceCheckSql(sourceCheck as SourceCheck)
      : undefined
    // Coverage findings (services/coverageFindings.ts): the same SQL as GET /findings counts. Each holds its
    // own My Assets part; the page opens it in the matching tab.
    const finding = c.req.query('finding')
    if (isAssetFinding(finding)) conditions.push(findingSql(finding))
    // Retired but active is about assets out of service: not hidden by the default status filter
    const aboutOutOfService = finding === 'retired_active' || sourceCheck === 'retired_active'

    // My Assets membership filter (new canonical param).
    if (inMyAssetsParam === 'true') conditions.push(eq(assets.inMyAssets, true))
    else if (inMyAssetsParam === 'false') conditions.push(eq(assets.inMyAssets, false))

    // `source` filters by the LAST observation method only (manual = hand/CSV and
    // never scanned since). This is NOT My Assets membership — use in_my_assets for
    // that. Unknown values are ignored (no filter), matching prior behavior.
    if (source === 'manual' || source === 'scan_active' || source === 'scan_passive' || source === 'agent' || source === 'scan_network') {
      conditions.push(eq(assets.source, source))
    }
    // "Seen by" (asset_sources): any source that has ever reported the asset
    const seenBy = c.req.query('seen_by')
    if (isSourceKind(seenBy)) {
      conditions.push(sql`EXISTS (SELECT 1 FROM ${assetSources} s WHERE s.asset_id = ${assets.assetId} AND s.source_kind = ${seenBy})`)
    }
    // Lifecycle: retired, lost and disposed assets, and archived ones, are hidden unless asked for
    // (lib/assetLifecycle.ts); a deep link to one asset always finds it.
    const lifecycleParam = c.req.query('lifecycle')
    if (isLifecycle(lifecycleParam)) conditions.push(and(eq(assets.lifecycle, lifecycleParam), sql`NOT ${archivedSql()}`)!)
    else if (lifecycleParam === 'out_of_service') conditions.push(outOfService())
    // Discovered devices not seen for 30 days (lib/assetLifecycle.ts), until a sighting brings them back
    else if (lifecycleParam === 'archived') conditions.push(archivedSql())
    else if (lifecycleParam !== 'all' && !assetIdParam && !aboutOutOfService) conditions.push(inService())

    const whereClause = and(...conditions, typeCond, checkCond)

    // When searching: current-field matches (hostname/IP/MAC) before history-only,
    // exact before partial, then last seen desc. Otherwise last seen desc.
    const orderByClause: SQL[] = (search && rowFieldMatch)
      ? [
          sql`CASE WHEN ${rowFieldMatch} THEN 0 ELSE 1 END`,
          sql`CASE WHEN ${assets.ipAddress} = ${search} OR lower(${assets.hostname}) = ${search.toLowerCase()}${normMac ? sql` OR ${assets.macAddress} = ${normMac}` : sql``} THEN 0 ELSE 1 END`,
          sql`${lastSeenExpr()} DESC NULLS LAST`,
          descPg(assets.createdAt),
        ]
      : [sql`${lastSeenExpr()} DESC NULLS LAST`, descPg(assets.createdAt)]

    // The endpoint inventory blob is only needed on the detail page; keep list rows light.
    const { endpointInventory: _inventory, ...listColumns } = getTableColumns(assets)
    const [rows, countRows] = await Promise.all([
      // mapWith: read back as a Date like the timestamp columns (JSON gives ISO), not Postgres' text form
      db.select({ ...listColumns, lastSeen: lastSeenExpr().mapWith(assets.lastScanned) }).from(assets).where(whereClause).orderBy(...orderByClause).limit(limit).offset(offset),
      db.select({ count: sql<number>`count(*)` }).from(assets).where(whereClause),
    ])

    // One extra query for the page's address rows (all rows → addressCount; the
    // matching subset feeds the per-asset "why it matched" explanation). No per-row
    // queries. Tenant-scoped to match the EXISTS above.
    const pageIds = rows.map(r => r.assetId)
    const addrByAsset = new Map<string, AddrRow[]>()
    if (pageIds.length > 0) {
      const addrScope = tenantScopeId
        ? and(inJson(assetAddresses.assetId, pageIds), eq(assetAddresses.tenantId, tenantScopeId))
        : inJson(assetAddresses.assetId, pageIds)
      const addrRows = await db.select({
        addressId: assetAddresses.addressId, assetId: assetAddresses.assetId, networkKey: assetAddresses.networkKey,
        ipAddress: assetAddresses.ipAddress, macAddress: assetAddresses.macAddress,
        firstSeen: assetAddresses.firstSeen, lastSeen: assetAddresses.lastSeen, endedAt: assetAddresses.endedAt,
      }).from(assetAddresses).where(addrScope)
      for (const r of addrRows) {
        const l = addrByAsset.get(r.assetId) ?? []; l.push(r as AddrRow); addrByAsset.set(r.assetId, l)
      }
    }

    // The connected tools listing each asset of the page (one query; empty without integrations)
    const chips = await sourceChips(db, pageIds)
    // "Seen by" of the page's assets (one query)
    const seen = await seenByOf(db, pageIds)

    const items = rows.map(r => {
      const rowsForAsset = addrByAsset.get(r.assetId) ?? []
      const addressCount = rowsForAsset.length
      const sources = chips.get(r.assetId) ?? []
      const seenBy = seen.get(r.assetId) ?? []
      if (search) {
        const { matches, matchedAddressCount } = computeMatches(r as MatchAsset, rowsForAsset, search)
        return { ...r, addressCount, matches, matchedAddressCount, sources, seenBy, archived: isArchived(r) }
      }
      return { ...r, addressCount, matches: [], matchedAddressCount: 0, sources, seenBy, archived: isArchived(r) }
    })

    // Within the returned page, current-field matches before history-only (ties keep
    // the DB order, which already applied the same rank + last_scanned desc).
    if (search) items.sort((a, b) => matchRank(a.matches) - matchRank(b.matches))

    // Chip counts for the filter bar (counts=1): per device type without the type filter. (The coverage
    // findings have their own counts, GET /findings.)
    let counts: { types: Record<string, number> } | undefined
    if (c.req.query('counts') === '1') {
      const typeRows = await db.select({ type: assets.deviceType, n: sql<number>`count(*)` })
        .from(assets).where(and(...conditions, checkCond)).groupBy(assets.deviceType)
      counts = { types: Object.fromEntries(typeRows.map((r) => [r.type, r.n])) }
    }

    return c.json({ total: countRows[0]?.count ?? 0, page, limit, items, counts })
  } catch (err) {
    console.error('assets GET / error:', err)
    return c.json({ detail: 'Failed to fetch assets' }, 500)
  }
})

// Machine identifiers agents reported for these assets (duplicate evidence).
// The machine identifiers of these assets: what their agents reported, plus the serial number a
// person or register put on the asset (the same evidence agent binding uses, lib/identityEvidence.ts).
async function tenantIdentifiers(db: ReturnType<typeof getDb>, assetIds: string[]): Promise<DupIdentifier[]> {
  const [reported, typed] = await Promise.all([
    db.select({ assetId: assetIdentifiers.assetId, kind: assetIdentifiers.kind, value: assetIdentifiers.value, source: assetIdentifiers.source })
      .from(assetIdentifiers).where(inJson(assetIdentifiers.assetId, assetIds)),
    db.select({ assetId: assets.assetId, serial: assets.serialNumber, tag: assets.assetTag })
      .from(assets).where(and(inJson(assets.assetId, assetIds), sql`(${assets.serialNumber} IS NOT NULL OR ${assets.assetTag} IS NOT NULL)`)),
  ])
  return [...reported,
    ...typed.filter((t) => t.serial).map((t) => ({ assetId: t.assetId, kind: 'serial', value: t.serial! })),
    ...typed.filter((t) => t.tag).map((t) => ({ assetId: t.assetId, kind: 'asset_tag', value: t.tag! }))]
}

// "Not a duplicate" decisions in scope (tenant, or all for a superadmin without one).
async function tenantDismissals(db: ReturnType<typeof getDb>, tenantId: string | null) {
  const rows = await db.select({
    dismissalId: duplicateDismissals.dismissalId, assetA: duplicateDismissals.assetA, assetB: duplicateDismissals.assetB,
    reasons: duplicateDismissals.reasons, dismissedAt: duplicateDismissals.dismissedAt, dismissedBy: users.username,
  }).from(duplicateDismissals)
    .leftJoin(users, eq(users.userId, duplicateDismissals.dismissedBy))
    .where(tenantId ? eq(duplicateDismissals.tenantId, tenantId) : undefined)
  return rows.map(r => ({ ...r, reasons: Array.isArray(r.reasons) ? (r.reasons as string[]) : [] }))
}

// ── GET /findings ─── the coverage findings (lib/coverageFindings.ts): counts, the networks not
// covered and the share of My Assets confirmed by two or more sources. The dashboard card, the
// Inventory bar and the reports read the same numbers; each count opens ?finding=<key>.
app.get('/findings', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const tenantId = user.role === 'superadmin' ? (c.req.query('tenant_id') || undefined) : (user.tenantId ?? undefined)
    if (user.role !== 'superadmin' && !tenantId) return c.json({ detail: 'No tenant' }, 400)
    return c.json(await coverageFindings(db, tenantId))
  } catch (err) {
    console.error('assets GET /findings error:', err)
    return c.json({ detail: 'Failed to load the coverage findings' }, 500)
  }
})

// ── GET /duplicates ─── detect duplicate asset groups (tenant-scoped) ──
// Subrequests: 4 (tenant assets, tenant addresses, agent-reported machine identifiers,
// "Not a duplicate" dismissals). Also returns the dismissed pairs, for Undo.
app.get('/duplicates', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const tenantId = user.role === 'superadmin' ? (c.req.query('tenant_id') ?? null) : (user.tenantId ?? null)
    const tCond = tenantId ? eq(assets.tenantId, tenantId) : undefined

    const assetRows = await db.select({
      assetId: assets.assetId, hostname: assets.hostname, ipAddress: assets.ipAddress, macAddress: assets.macAddress,
      source: assets.source, inMyAssets: assets.inMyAssets, deviceType: assets.deviceType, lastScanned: assets.lastScanned, createdAt: assets.createdAt, hostKey: assets.hostKey,
    }).from(assets).where(tCond)

    const ids = assetRows.map(a => a.assetId)
    const addrRows = ids.length
      ? await db.select({
          addressId: assetAddresses.addressId, assetId: assetAddresses.assetId, networkKey: assetAddresses.networkKey,
          ipAddress: assetAddresses.ipAddress, macAddress: assetAddresses.macAddress, endedAt: assetAddresses.endedAt,
          firstSeen: assetAddresses.firstSeen, lastSeen: assetAddresses.lastSeen,
        }).from(assetAddresses).where(inJson(assetAddresses.assetId, ids))
      : []

    const idRows = ids.length ? await tenantIdentifiers(db, ids) : []
    const dismissals = await tenantDismissals(db, tenantId)
    const groups = findDuplicateGroups(assetRows as DupAsset[], addrRows as DupAddress[], undefined, idRows, dismissals)
    const byId = new Map(assetRows.map(a => [a.assetId, a]))
    const brief = (id: string) => { const a = byId.get(id)!; return { assetId: a.assetId, hostname: a.hostname, ipAddress: a.ipAddress, inMyAssets: a.inMyAssets } }
    const reraisedPairs = new Set(groups.flatMap(g => g.reraised ? g.edges.map(e => pairKey(e.a, e.b)) : []))
    const dismissed = dismissals
      .filter(d => byId.has(d.assetA) && byId.has(d.assetB) && !reraisedPairs.has(pairKey(d.assetA, d.assetB)))
      .map(d => ({ dismissal_id: d.dismissalId, assets: [brief(d.assetA), brief(d.assetB)], reasons: d.reasons, dismissed_at: d.dismissedAt, dismissed_by: d.dismissedBy }))
    return c.json({ groups, count: groups.length, safe_count: groups.filter(g => g.confidence === 'safe').length, dismissed })
  } catch (err) {
    console.error('assets GET /duplicates error:', err)
    return c.json({ detail: 'Failed to detect duplicates' }, 500)
  }
})

// ── POST /duplicates/dismiss ─── "Not a duplicate" ──
// The analyst says these assets (all in ONE current duplicate group) are different
// machines. Every evidence link between them is recorded as a dismissed pair, with the
// evidence shown now; the pair leaves the Duplicates list until undone, or until new
// strong evidence links it. Groups are recomputed server-side (client contents are never
// trusted). Subrequests: 4 (as GET /duplicates) + 1 batch (pairs + audit).
const dismissSchema = z.object({ asset_ids: z.array(z.string().uuid()).min(2).max(20) })
app.post('/duplicates/dismiss', authMiddleware, requireAction('asset.duplicate.dismiss'), zValidator('json', dismissSchema), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const askedIds = [...new Set(c.req.valid('json').asset_ids)]
    if (askedIds.length < 2) return c.json({ detail: 'Choose at least two different assets' }, 400)

    const [first] = await db.select({ tenantId: assets.tenantId }).from(assets).where(eq(assets.assetId, askedIds[0]!)).limit(1)
    if (!first) return c.json({ detail: 'Asset not found' }, 404)
    if (user.role !== 'superadmin' && first.tenantId !== user.tenantId) return c.json({ detail: 'Asset not found' }, 404)
    const tenantId = first.tenantId

    const assetRows = await db.select({
      assetId: assets.assetId, hostname: assets.hostname, ipAddress: assets.ipAddress, macAddress: assets.macAddress,
      source: assets.source, inMyAssets: assets.inMyAssets, deviceType: assets.deviceType, lastScanned: assets.lastScanned, createdAt: assets.createdAt, hostKey: assets.hostKey,
    }).from(assets).where(tenantId ? eq(assets.tenantId, tenantId) : isNull(assets.tenantId))
    const ids = assetRows.map(a => a.assetId)
    const addrRows = await db.select({
      addressId: assetAddresses.addressId, assetId: assetAddresses.assetId, networkKey: assetAddresses.networkKey,
      ipAddress: assetAddresses.ipAddress, macAddress: assetAddresses.macAddress, endedAt: assetAddresses.endedAt,
      firstSeen: assetAddresses.firstSeen, lastSeen: assetAddresses.lastSeen,
    }).from(assetAddresses).where(inJson(assetAddresses.assetId, ids))
    const idRows = await tenantIdentifiers(db, ids)
    const dismissals = await tenantDismissals(db, tenantId)

    const groups = findDuplicateGroups(assetRows as DupAsset[], addrRows as DupAddress[], undefined, idRows, dismissals)
    const asked = new Set(askedIds)
    const group = groups.find(g => askedIds.every(id => g.assets.some(a => a.assetId === id)))
    if (!group) return c.json({ detail: 'These assets are not (or no longer) in one duplicate group. Refresh the list.' }, 409)

    // Every link between the chosen assets becomes one dismissed pair (evidence merged per pair).
    const byPair = new Map<string, DupDismissal>()
    for (const e of group.edges) {
      if (!asked.has(e.a) || !asked.has(e.b)) continue
      const [a, b] = e.a < e.b ? [e.a, e.b] : [e.b, e.a]
      const d = byPair.get(pairKey(a, b)) ?? { assetA: a, assetB: b, reasons: [] }
      if (!d.reasons.includes(e.reason)) d.reasons.push(e.reason)
      byPair.set(pairKey(a, b), d)
    }
    if (byPair.size === 0) return c.json({ detail: 'No evidence links these assets directly. Choose assets that are linked, or merge the others first.' }, 400)

    const now = new Date()
    const pairs = [...byPair.values()]
    await db.batch([
      ...pairs.map(d => db.insert(duplicateDismissals)
        .values({ tenantId, assetA: d.assetA, assetB: d.assetB, reasons: d.reasons, dismissedBy: user.userId, dismissedAt: now })
        .onConflictDoUpdate({ target: [duplicateDismissals.assetA, duplicateDismissals.assetB], set: { reasons: d.reasons, dismissedBy: user.userId, dismissedAt: now } })),
      db.insert(auditLogs).values({
        userId: user.userId, tenantId, actionType: 'asset.duplicate_dismiss', targetEntity: group.groupId,
        previousState: null, newState: { asset_ids: askedIds, pairs },
      }),
    ] as unknown as Parameters<typeof db.batch>[0])
    return c.json({ dismissed: pairs.length, message: `Marked as not duplicates (${pairs.length} pair${pairs.length === 1 ? '' : 's'}).` })
  } catch (err) {
    console.error('assets POST /duplicates/dismiss error:', err)
    return c.json({ detail: 'Failed to dismiss the duplicate group' }, 500)
  }
})

// ── DELETE /duplicates/dismissals/:dismissalId ─── Undo "Not a duplicate" ──
// The pair is detected again on the next duplicates read. Subrequests: 1 + 1 batch.
app.delete('/duplicates/dismissals/:dismissalId', authMiddleware, requireAction('asset.duplicate.dismiss'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { dismissalId } = c.req.param()
    if (!z.string().uuid().safeParse(dismissalId).success) return c.json({ detail: 'Invalid id' }, 400)
    const [row] = await db.select().from(duplicateDismissals).where(eq(duplicateDismissals.dismissalId, dismissalId)).limit(1)
    if (!row || (user.role !== 'superadmin' && row.tenantId !== user.tenantId)) return c.json({ detail: 'Not found' }, 404)
    await db.batch([
      db.delete(duplicateDismissals).where(eq(duplicateDismissals.dismissalId, dismissalId)),
      db.insert(auditLogs).values({
        userId: user.userId, tenantId: row.tenantId, actionType: 'asset.duplicate_undismiss', targetEntity: dismissalId,
        previousState: { asset_a: row.assetA, asset_b: row.assetB, reasons: row.reasons }, newState: null,
      }),
    ])
    return c.json({ message: 'Undone: the pair is checked for duplicates again.' })
  } catch (err) {
    console.error('assets DELETE /duplicates/dismissals error:', err)
    return c.json({ detail: 'Failed to undo' }, 500)
  }
})

// ── POST /merge ─── merge losers into a survivor (one db.batch) ──
// Subrequests: 4 reads (assets, addresses, relationships, topology) + 1 batch;
// dry_run: those 4 reads + 3 count reads (events/sboms/deps), no writes.
const mergeSchema = z.object({
  survivor_id: z.string().uuid(),
  loser_ids: z.array(z.string().uuid()).min(1).max(10),
  dry_run: z.boolean().optional(),
  // required when the assets share no evidence (lib/duplicates.ts finds no group holding them all)
  reason: z.string().max(500).optional(),
})

/** Runs a planned merge with its journal (services/mergeJournal.ts) in one batch: undoable for 30 days. */
export async function runMerge(db: ReturnType<typeof getDb>, p: {
  survivor: typeof assets.$inferSelect; losers: (typeof assets.$inferSelect)[]; plan: ReturnType<typeof planMerge>
  userId: string; evidence: string[]; reason: string | null
}): Promise<string> {
  const keep = p.plan.ops.find((o): o is Extract<MergeOp, { k: 'keepSoftware' }> => o.k === 'keepSoftware')?.keepAssetId ?? p.survivor.assetId
  const ended = p.plan.ops.flatMap((o) => (o.k === 'endAddress' || o.k === 'endAddressAt' ? [o.addressId] : []))
  const loserIds = p.losers.map((l) => l.assetId)
  const journal = await readJournal(db, p.survivor.assetId, loserIds, keep, ended)
  const mergeId = crypto.randomUUID()
  const j = journalStatements(db, {
    mergeId, tenantId: p.survivor.tenantId, survivorId: p.survivor.assetId, loserIds,
    loserNames: p.losers.map((l) => l.hostname || l.ipAddress || l.macAddress || 'unnamed'),
    evidence: p.evidence, reason: p.reason, journal, userId: p.userId,
  })
  const stmts = p.plan.ops.flatMap(op => mergeOpToStmts(db, op, { userId: p.userId, tenantId: p.survivor.tenantId }))
  await db.batch([j.first, ...stmts, j.last] as unknown as Parameters<typeof db.batch>[0])
  return mergeId
}
app.post('/merge', authMiddleware, requireAction('asset.merge'), zValidator('json', mergeSchema), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { survivor_id, loser_ids, dry_run, reason } = c.req.valid('json')

    if (loser_ids.includes(survivor_id)) return c.json({ detail: 'survivor_id cannot be in loser_ids' }, 400)
    const uniqueLosers = [...new Set(loser_ids)]
    const allIds = [survivor_id, ...uniqueLosers]

    const assetRows = await db.select().from(assets).where(inJson(assets.assetId, allIds))
    const survivor = assetRows.find(a => a.assetId === survivor_id)
    if (!survivor) return c.json({ detail: 'Survivor not found' }, 404)
    const tenantId = survivor.tenantId
    if (user.role !== 'superadmin' && tenantId !== user.tenantId) return c.json({ detail: 'Survivor not found' }, 404)
    if (assetRows.length !== allIds.length) return c.json({ detail: 'One or more ids not found' }, 400)
    if (assetRows.some(a => a.tenantId !== tenantId)) return c.json({ detail: 'All assets must belong to the same tenant' }, 400)

    const losers = uniqueLosers.map(id => assetRows.find(a => a.assetId === id)!)

    const addrRows = await db.select({
      addressId: assetAddresses.addressId, assetId: assetAddresses.assetId, networkKey: assetAddresses.networkKey,
      ipAddress: assetAddresses.ipAddress, macAddress: assetAddresses.macAddress, endedAt: assetAddresses.endedAt, lastSeen: assetAddresses.lastSeen, firstSeen: assetAddresses.firstSeen,
    }).from(assetAddresses).where(inJson(assetAddresses.assetId, allIds))

    // Shared evidence (the duplicate review's rules on these assets alone; a "Not a duplicate" is
    // overruled by the person merging): without it, a typed reason, kept with the merge and audited
    const evidenceGroup = findDuplicateGroups(assetRows as unknown as DupAsset[], addrRows as DupAddress[], undefined, await tenantIdentifiers(db, allIds), [])
      .find((g) => allIds.every((id) => g.assets.some((a) => a.assetId === id)))
    const evidence = evidenceGroup?.reasons ?? []
    if (!evidenceGroup && !dry_run && !reasonOk(reason)) {
      return c.json({ code: 'reason_required', detail: 'These assets share no evidence (no common serial, hardware ID, MAC, name or address). Say why they are the same device (at least 10 characters).' }, 400)
    }
    const relRows = await db.select({
      relationshipId: assetRelationships.relationshipId, sourceAssetId: assetRelationships.sourceAssetId,
      targetAssetId: assetRelationships.targetAssetId, relationshipType: assetRelationships.relationshipType,
    }).from(assetRelationships).where(or(inJson(assetRelationships.sourceAssetId, allIds), inJson(assetRelationships.targetAssetId, allIds)))
    const topoRows = await db.select({ nodeId: topologyNodes.nodeId, assetId: topologyNodes.assetId })
      .from(topologyNodes).where(inJson(topologyNodes.assetId, allIds))

    const related: MergeRelated = { addresses: addrRows, relationships: relRows, topologyNodes: topoRows.filter((n): n is { nodeId: string; assetId: string } => n.assetId != null) }
    const plan = planMerge(survivor as MergeAsset, losers as MergeAsset[], related)

    if (dry_run) {
      const [ev] = await db.select({ n: sql<number>`count(*)` }).from(events).where(inJson(events.assetId, uniqueLosers))
      const [sb] = await db.select({ n: sql<number>`count(*)` }).from(sboms).where(inJson(sboms.assetId, uniqueLosers))
      const [dp] = await db.select({ n: sql<number>`count(*)` }).from(dependencies).where(inJson(dependencies.assetId, uniqueLosers))
      return c.json({
        dry_run: true, survivor_id, loser_ids: uniqueLosers,
        counts: { ...plan.counts, eventsMoved: ev?.n ?? 0, sbomsMoved: sb?.n ?? 0, dependenciesMoved: dp?.n ?? 0 },
        merged_fields: plan.mergedFields,
        evidence, reason_required: !evidenceGroup,
      })
    }

    const mergeId = await runMerge(db, { survivor, losers, plan, userId: user.userId, evidence, reason: evidenceGroup ? null : reason!.trim() })
    refreshRelationshipsLater(c, tenantId)                 // the relationships, in the background
    return c.json({ merged: true, merge_id: mergeId, survivor_id, removed: uniqueLosers, counts: plan.counts, undo_days: MERGE_UNDO_DAYS })
  } catch (err) {
    if (err instanceof ValueTooLarge) return c.json({ detail: 'These assets hold too much data to merge in one step (the merge could not be undone); merge fewer of them at a time. Nothing was changed.' }, 413)
    console.error('assets POST /merge error:', err)
    return c.json({ detail: 'Failed to merge assets' }, 500)
  }
})

// ── POST /duplicates/merge-safe ─── auto-merge up to 4 SAFE groups ──
// Groups are RECOMPUTED server-side (client group contents are never trusted).
// Subrequests: 4 (assets, addresses, identifiers, dismissals) + 2 (relationships, topology) + up to 4 batches = ~10.
const mergeSafeSchema = z.object({ group_ids: z.array(z.string()).optional(), dry_run: z.boolean().optional() })
app.post('/duplicates/merge-safe', authMiddleware, requireAction('asset.merge'), zValidator('json', mergeSafeSchema), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { group_ids, dry_run } = c.req.valid('json')
    const tenantId = user.role === 'superadmin' ? (c.req.query('tenant_id') ?? null) : (user.tenantId ?? null)
    const tCond = tenantId ? eq(assets.tenantId, tenantId) : undefined

    const assetRows = await db.select().from(assets).where(tCond)
    const assetById = new Map(assetRows.map(a => [a.assetId, a]))
    const allAssetIds = assetRows.map(a => a.assetId)
    const addrRows = allAssetIds.length
      ? await db.select({
          addressId: assetAddresses.addressId, assetId: assetAddresses.assetId, networkKey: assetAddresses.networkKey,
          ipAddress: assetAddresses.ipAddress, macAddress: assetAddresses.macAddress, endedAt: assetAddresses.endedAt, lastSeen: assetAddresses.lastSeen, firstSeen: assetAddresses.firstSeen,
        }).from(assetAddresses).where(inJson(assetAddresses.assetId, allAssetIds))
      : []

    const idRows = allAssetIds.length ? await tenantIdentifiers(db, allAssetIds) : []
    const dismissals = await tenantDismissals(db, tenantId)
    let groups = findDuplicateGroups(assetRows as unknown as DupAsset[], addrRows as DupAddress[], undefined, idRows, dismissals)
      .filter(g => g.confidence === 'safe')
    if (group_ids && group_ids.length) groups = groups.filter(g => group_ids.includes(g.groupId))

    const CAP = 4
    const toProcess = groups.slice(0, CAP)
    const remaining = Math.max(0, groups.length - toProcess.length)

    // Prefetch relationships + topology for all assets across the groups to process.
    const groupAssetIds = [...new Set(toProcess.flatMap(g => g.assets.map(a => a.assetId)))]
    const relRows = groupAssetIds.length
      ? await db.select({ relationshipId: assetRelationships.relationshipId, sourceAssetId: assetRelationships.sourceAssetId, targetAssetId: assetRelationships.targetAssetId, relationshipType: assetRelationships.relationshipType })
          .from(assetRelationships).where(or(inJson(assetRelationships.sourceAssetId, groupAssetIds), inJson(assetRelationships.targetAssetId, groupAssetIds)))
      : []
    const topoRows = groupAssetIds.length
      ? await db.select({ nodeId: topologyNodes.nodeId, assetId: topologyNodes.assetId }).from(topologyNodes).where(inJson(topologyNodes.assetId, groupAssetIds))
      : []

    const merged: { group_id: string; survivor_id: string; removed: string[] }[] = []
    const failed: { group_id: string; error: string }[] = []

    for (const g of toProcess) {
      const survivorId = g.suggestedSurvivorId
      const survivor = assetById.get(survivorId)!
      const losers = g.assets.map(a => a.assetId).filter(id => id !== survivorId).map(id => assetById.get(id)!)
      const ids = new Set(g.assets.map(a => a.assetId))
      const related: MergeRelated = {
        addresses: addrRows.filter(a => ids.has(a.assetId)),
        relationships: relRows.filter(r => ids.has(r.sourceAssetId) || ids.has(r.targetAssetId)),
        topologyNodes: topoRows.filter((n): n is { nodeId: string; assetId: string } => n.assetId != null && ids.has(n.assetId)),
      }
      const plan = planMerge(survivor as MergeAsset, losers as MergeAsset[], related)
      if (dry_run) { merged.push({ group_id: g.groupId, survivor_id: survivorId, removed: losers.map(l => l.assetId) }); continue }
      try {
        await runMerge(db, { survivor, losers, plan, userId: user.userId, evidence: g.reasons, reason: null })
        merged.push({ group_id: g.groupId, survivor_id: survivorId, removed: losers.map(l => l.assetId) })
      } catch (e) {
        failed.push({ group_id: g.groupId, error: (e as Error)?.message ?? 'merge failed' })
      }
    }

    if (!dry_run && merged.length) refreshRelationshipsLater(c, tenantId)
    return c.json({ dry_run: dry_run ?? false, merged, remaining, failed })
  } catch (err) {
    console.error('assets POST /duplicates/merge-safe error:', err)
    return c.json({ detail: 'Failed to merge safe duplicates' }, 500)
  }
})

// ── POST /merges/:mergeId/undo ─── Undo merge (services/mergeJournal.ts), for MERGE_UNDO_DAYS ──
app.post('/merges/:mergeId/undo', authMiddleware, requireAction('asset.merge'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const mergeId = c.req.param('mergeId')
    if (!z.string().uuid().safeParse(mergeId).success) return c.json({ detail: 'Merge not found' }, 404)
    const [m] = await db.select().from(assetMerges).where(eq(assetMerges.mergeId, mergeId)).limit(1)
    if (!m || (user.role !== 'superadmin' && m.tenantId !== user.tenantId)) return c.json({ detail: 'Merge not found' }, 404)
    const refusal = undoRefusal({ mergedAt: m.mergedAt, undoneAt: m.undoneAt, hasAfter: m.survivorAfter != null })
    if (refusal) return c.json({ detail: refusal }, 409)
    // a copy's id in use again means it is back already (an earlier undo of a later merge cannot do that)
    const [back] = await db.select({ n: sql<number>`count(*)` }).from(assets).where(inJson(assets.assetId, m.loserIds as string[]))
    if (back?.n) return c.json({ detail: 'These assets are already in the inventory' }, 409)
    const r = await undoMerge(db, m, user.userId)
    if (m.tenantId) clearFrameworkCache(m.tenantId)
    refreshRelationshipsLater(c, m.tenantId)
    return c.json({ undone: true, restored: r.restored, fields_reverted: r.fieldsReverted })
  } catch (err) {
    console.error('assets POST /merges/:mergeId/undo error:', err)
    return c.json({ detail: 'Failed to undo the merge' }, 500)
  }
})

// ── GET /:assetId/drift ─── the drift history (services/drift.ts): every change seen, newest first ──
app.get('/:assetId/drift', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const assetId = c.req.param('assetId')
    if (!z.string().uuid().safeParse(assetId).success) return c.json({ items: [] })
    const limit = Math.min(200, Math.max(1, parseInt(c.req.query('limit') ?? '50')))
    const rows = await db.select({
      drift_id: assetDrift.driftId, field: assetDrift.field, from: assetDrift.fromValue, to: assetDrift.toValue,
      source: assetDrift.source, outcome: assetDrift.outcome, event_id: assetDrift.eventId, at: assetDrift.at, by: users.username,
    }).from(assetDrift).leftJoin(users, eq(users.userId, assetDrift.userId))
      .where(and(eq(assetDrift.assetId, assetId), user.role === 'superadmin' ? undefined : eq(assetDrift.tenantId, user.tenantId ?? '00000000-0000-0000-0000-000000000000')))
      .orderBy(descPg(assetDrift.at)).limit(limit)
    return c.json({ items: rows })
  } catch (err) {
    console.error('assets GET /:assetId/drift error:', err)
    return c.json({ detail: 'Failed to load the drift history' }, 500)
  }
})

// ── GET /:assetId/merges ─── merges into this asset that can still be undone ──
app.get('/:assetId/merges', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const assetId = c.req.param('assetId')
    if (!z.string().uuid().safeParse(assetId).success) return c.json({ merges: [] })
    const since = new Date(Date.now() - MERGE_UNDO_DAYS * 86400_000).toISOString()
    const rows = await db.select({
      mergeId: assetMerges.mergeId, tenantId: assetMerges.tenantId, mergedAt: assetMerges.mergedAt, loserNames: assetMerges.loserNames,
      loserCount: sql<number>`json_array_length(${assetMerges.loserIds})`, evidence: assetMerges.evidence, reason: assetMerges.reason,
      mergedBy: users.username,
    }).from(assetMerges).leftJoin(users, eq(users.userId, assetMerges.mergedBy))
      .where(and(eq(assetMerges.survivorId, assetId), isNull(assetMerges.undoneAt), sql`${assetMerges.mergedAt} >= ${since}`,
        sql`${assetMerges.survivorAfter} IS NOT NULL`, user.role === 'superadmin' ? undefined : eq(assetMerges.tenantId, user.tenantId ?? '00000000-0000-0000-0000-000000000000')))
      .orderBy(descPg(assetMerges.mergedAt))
    return c.json({
      undo_days: MERGE_UNDO_DAYS,
      merges: rows.map((r) => ({
        merge_id: r.mergeId, merged_at: r.mergedAt, merged_by: r.mergedBy, loser_names: r.loserNames, loser_count: r.loserCount,
        evidence: r.evidence, reason: r.reason, undo_until: new Date(new Date(r.mergedAt).getTime() + MERGE_UNDO_DAYS * 86400_000),
      })),
    })
  } catch (err) {
    console.error('assets GET /:assetId/merges error:', err)
    return c.json({ detail: 'Failed to load the merges' }, 500)
  }
})

// ── GET /:assetId ────────────────────────────────────────────────
app.get('/:assetId', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()

    const [asset] = await db.select().from(assets).where(eq(assets.assetId, assetId)).limit(1)

    if (!asset) {
      return c.json({ detail: 'Asset not found' }, 404)
    }

    if (user.role !== 'superadmin' && asset.tenantId !== user.tenantId) {
      return c.json({ detail: 'Asset not found' }, 404)
    }

    // The EagleEye agents running on this machine (a network agent sends no inventory, so this is
    // how its machine shows it).
    const agentsHere = await db.select({ agent_id: agents.agentId, name: agents.name, kind: agents.kind })
      .from(agents).where(and(eq(agents.hostAssetId, assetId), isNull(agents.retiredAt)))
    const baseline = readBaseline(asset.endpointInventory, (asset.securityBaseline as StoredBaseline | null) ?? null)
    const baselineTarget = baseline && asset.tenantId ? await tenantTarget(db, asset.tenantId) : null
    // The RMiT groups go with it so the card can group and title the checks (lib/rmitMap.ts)
    // PDPA: why UMEagleEye thinks it may hold personal data (lib/personalData.ts), for the person who marks it
    const personalDataReasonsHere = personalDataReasons({
      hostname: asset.hostname, deviceType: asset.deviceType, vendor: asset.hardwareVendor, ports: extractPorts(asset.osInfo as Record<string, unknown>),
    })
    // "Seen by" and the one Last seen (newest sensor sighting, lib/assetLifecycle.ts)
    const seenBy = (await seenByOf(db, [assetId])).get(assetId) ?? []
    const times = [asset.lastScanned, asset.inventoryCollectedAt].filter((t): t is Date => !!t).map((t) => new Date(t).getTime())
    return c.json({
      ...asset, agents_here: agentsHere, personal_data_reasons: personalDataReasonsHere,
      seenBy, lastSeen: times.length ? new Date(Math.max(...times)).toISOString() : null,
      // archived (not seen for 30 days in Discovered) and when it would be deleted
      archived: isArchived(asset),
      archive_deletes_at: isArchived(asset) ? new Date(new Date(asset.archivedAt!).getTime() + ARCHIVE_KEEP_DAYS * 86400_000).toISOString() : null,
      // USB storage on this computer, from its agent's facts (lib/removableMedia.ts; PDP Standard 4.1(9), 6.1(7));
      // none for a phone, whose app does not report it (the PDPA tab counts computers only, too)
      removable_media: asset.endpointInventory && (asset.endpointInventory as { platform?: string }).platform !== 'android'
        ? removableMediaState(asset.endpointInventory) : null,
      baseline: baseline && { ...baseline, target: baselineTarget, rmit: { issue: RMIT_ISSUE, groups: RMIT_GROUPS } },
      // type, maker, model and OS with confidence and evidence (lib/identification.ts, computed on read)
      identification: identify({
        hostname: asset.hostname, mac: asset.macAddress, macVendor: asset.hardwareVendor,
        osInfo: asset.osInfo as Record<string, unknown> | null, deviceType: asset.deviceType,
        deviceTypeSource: asset.deviceTypeSource, inventory: asset.endpointInventory as Record<string, unknown> | null,
      }),
    })
  } catch (err) {
    console.error('assets GET /:assetId error:', err)
    return c.json({ detail: 'Failed to fetch asset' }, 500)
  }
})

// ── GET /:assetId/software — installed software reported by the agent on this asset ──
app.get('/:assetId/software', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()
    if (!z.string().uuid().safeParse(assetId).success) return c.json({ detail: 'Invalid asset id' }, 400)

    const [asset] = await db.select({ tenantId: assets.tenantId }).from(assets).where(eq(assets.assetId, assetId)).limit(1)
    if (!asset || (user.role !== 'superadmin' && asset.tenantId !== user.tenantId)) {
      return c.json({ detail: 'Asset not found' }, 404)
    }

    const rows = await db.select({
      softwareId: assetSoftware.softwareId, name: assetSoftware.name, version: assetSoftware.version,
      publisher: assetSoftware.publisher, installDate: assetSoftware.installDate, scope: assetSoftware.scope,
      arch: assetSoftware.arch, source: assetSoftware.source, firstSeen: assetSoftware.firstSeen, lastSeen: assetSoftware.lastSeen,
    }).from(assetSoftware).where(eq(assetSoftware.assetId, assetId)).orderBy(ascPg(sql`lower(${assetSoftware.name})`), ascPg(assetSoftware.version))

    return c.json({ asset_id: assetId, total: rows.length, items: rows })
  } catch (err) {
    console.error('assets GET /:assetId/software error:', err)
    return c.json({ detail: 'Failed to fetch software' }, 500)
  }
})

// ── PUT /:assetId/personal-data — whether it holds personal data (PDPA), as a person decides ──
// value: none | personal | sensitive, or null to unmark. Audited; never set by a scan (lib/personalData.ts
// only suggests). The Frameworks page's PDPA rows count the marked assets.
app.put('/:assetId/personal-data', authMiddleware, requireAction('asset.edit'),
  zValidator('json', z.object({ value: z.enum(PERSONAL_DATA_VALUES).nullable() })), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()
    if (!z.string().uuid().safeParse(assetId).success) return c.json({ detail: 'Invalid asset id' }, 400)
    const { value } = c.req.valid('json')
    const [asset] = await db.select({ tenantId: assets.tenantId, personalData: assets.personalData }).from(assets).where(eq(assets.assetId, assetId)).limit(1)
    if (!asset || (user.role !== 'superadmin' && asset.tenantId !== user.tenantId)) return c.json({ detail: 'Asset not found' }, 404)
    const at = new Date()
    await db.update(assets).set({ personalData: value, personalDataAt: value == null ? null : at }).where(eq(assets.assetId, assetId))
    await audit(db, c, { userId: user.userId, tenantId: asset.tenantId, actionType: 'asset.personal_data', targetEntity: assetId,
      previousState: { personal_data: asset.personalData }, newState: { personal_data: value } })
    // Personal data raises importance (criticality v3): scored again now, not at the nightly run
    await rescoreAssets(db, asset.tenantId, [assetId]).catch((err) => console.error('personal-data rescore failed:', err))
    if (asset.tenantId) clearFrameworkCache(asset.tenantId)
    return c.json({ asset_id: assetId, personal_data: value, personal_data_at: value == null ? null : at.toISOString() })
  } catch (err) {
    console.error('assets PUT /:assetId/personal-data error:', err)
    return c.json({ detail: 'Failed to save' }, 500)
  }
})

// ── DELETE /:assetId/inventory — remove the agent-reported inventory of one asset ──
// Clears the stored endpoint inventory, the installed-software list and the machine
// identifiers the agent reported (personal-data removal on request). The asset itself,
// its scans and alerts stay. The agent on that
// machine sends a fresh inventory at its next run unless it is stopped or set to
// --no-inventory. Subrequests: 1 (asset) + 1 (count) + 1 (batch).
app.delete('/:assetId/inventory', authMiddleware, requireAction('asset.inventory.clear'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()
    if (!z.string().uuid().safeParse(assetId).success) return c.json({ detail: 'Invalid asset id' }, 400)

    const [asset] = await db.select({ tenantId: assets.tenantId, inventoryCollectedAt: assets.inventoryCollectedAt })
      .from(assets).where(eq(assets.assetId, assetId)).limit(1)
    if (!asset || (user.role !== 'superadmin' && asset.tenantId !== user.tenantId)) {
      return c.json({ detail: 'Asset not found' }, 404)
    }

    const [counted] = await db.select({ n: sql<number>`count(*)` }).from(assetSoftware).where(eq(assetSoftware.assetId, assetId))
    const softwareRemoved = counted?.n ?? 0
    await db.batch([
      db.delete(assetSoftware).where(eq(assetSoftware.assetId, assetId)),
      db.delete(assetIdentifiers).where(eq(assetIdentifiers.assetId, assetId)),
      db.update(assets).set({ endpointInventory: null, inventoryCollectedAt: null, ...postureColumns(null, null), ...baselineColumns(null, null), updatedAt: new Date() }).where(eq(assets.assetId, assetId)),
      db.insert(auditLogs).values({
        userId: user.userId, tenantId: asset.tenantId, actionType: 'asset.inventory_clear', targetEntity: assetId,
        previousState: { inventory_collected_at: asset.inventoryCollectedAt, software_count: softwareRemoved },
        newState: { inventory_collected_at: null, software_count: 0 },
      }),
    ])
    return c.json({ cleared: true, software_removed: softwareRemoved })
  } catch (err) {
    console.error('assets DELETE /:assetId/inventory error:', err)
    return c.json({ detail: 'Failed to clear inventory' }, 500)
  }
})

// ── GET /:assetId/addresses — full address timeline (tenant-scoped, 1 query) ──
app.get('/:assetId/addresses', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()
    if (!z.string().uuid().safeParse(assetId).success) return c.json({ detail: 'Invalid asset id' }, 400)

    const tenantScopeId = user.role !== 'superadmin' ? (user.tenantId ?? null) : (c.req.query('tenant_id') ?? null)
    const where = tenantScopeId
      ? and(eq(assetAddresses.assetId, assetId), eq(assetAddresses.tenantId, tenantScopeId))
      : eq(assetAddresses.assetId, assetId)

    const rows = await db.select({
      addressId: assetAddresses.addressId, networkKey: assetAddresses.networkKey,
      ipAddress: assetAddresses.ipAddress, macAddress: assetAddresses.macAddress,
      firstSeen: assetAddresses.firstSeen, lastSeen: assetAddresses.lastSeen, endedAt: assetAddresses.endedAt,
    }).from(assetAddresses).where(where).orderBy(descPg(assetAddresses.lastSeen))

    return c.json({
      asset_id: assetId,
      addresses: rows.map(r => ({
        addressId: r.addressId, ipAddress: r.ipAddress, macAddress: r.macAddress, networkKey: r.networkKey,
        firstSeen: r.firstSeen, lastSeen: r.lastSeen, endedAt: r.endedAt, isCurrent: r.endedAt == null,
      })),
    })
  } catch (err) {
    console.error('assets GET /:assetId/addresses error:', err)
    return c.json({ detail: 'Failed to fetch addresses' }, 500)
  }
})

// What the organisation knows about an asset (set by a person here; lib/fieldTrust.ts keeps a
// sensor or tool from overwriting it). An emptied text field means "not known" (NULL).
const organisationFields = {
  serial_number: z.string().max(64).optional(),
  model: z.string().max(128).optional(),
  asset_tag: z.string().max(64).optional(),
  location: z.string().max(128).optional(),
  department: z.string().max(128).optional(),
  tags: z.array(z.string().trim().min(1).max(40)).max(20).optional(),
  lifecycle: z.enum(LIFECYCLES).optional(),
}
type OrganisationBody = { [K in keyof typeof organisationFields]?: z.infer<typeof organisationFields[K]> }

/** The assets column of each field that field_origin tracks. */
const FIELD_COLUMN = {
  hostname: 'hostname', serial_number: 'serialNumber', model: 'model', owner: 'owner', location: 'location',
  department: 'department', asset_tag: 'assetTag', lifecycle: 'lifecycle', tags: 'tags',
} as const satisfies Record<TrackedField, keyof typeof assets.$inferInsert>
const isFilled = (v: unknown) => v != null && !(Array.isArray(v) && v.length === 0)

/**
 * field_origin with the `cleared` keys removed and `patch` laid over it (Postgres: (col - ARRAY[..]::text[]) || patch::jsonb).
 * Every patch entry has the same two keys, so json_patch's recursive merge replaces an entry as jsonb's `||` did.
 * cleared holds only names from TRACKED_FIELDS, so it is safe to inline.
 */
function fieldOriginUpdate(cleared: readonly TrackedField[], patch: object): SQL {
  const base = cleared.length ? sql`json_remove(${assets.fieldOrigin}, ${sql.raw(cleared.map((f) => `'$.${f}'`).join(', '))})` : sql`${assets.fieldOrigin}`
  return sql`json_patch(${base}, ${JSON.stringify(patch)})`
}

/** The columns and field_origin entries a person's values set (POST and PATCH). */
function organisationUpdate(body: OrganisationBody, now: Date): { set: Partial<typeof assets.$inferInsert>; fields: TrackedField[] } {
  const set: Partial<typeof assets.$inferInsert> = {}
  const fields: TrackedField[] = []
  const text = (v: string | undefined, col: 'serialNumber' | 'model' | 'assetTag' | 'location' | 'department', field: TrackedField) => {
    if (v === undefined) return
    set[col] = field === 'serial_number' ? (v.trim().toUpperCase() || null) : (v.trim() || null)
    fields.push(field)
  }
  text(body.serial_number, 'serialNumber', 'serial_number')
  text(body.model, 'model', 'model')
  text(body.asset_tag, 'assetTag', 'asset_tag')
  text(body.location, 'location', 'location')
  text(body.department, 'department', 'department')
  if (body.tags !== undefined) { set.tags = [...new Set(body.tags)]; fields.push('tags') }
  if (body.lifecycle !== undefined) { set.lifecycle = body.lifecycle; set.lifecycleAt = now; fields.push('lifecycle') }
  return { set, fields }
}

// ── POST / ───────────────────────────────────────────────────────
const createAssetSchema = z.object({
  ...organisationFields,
  // optional: an asset the organisation knows before any sensor has seen it (a laptop in the
  // register, a spare in stock); it then needs a name, serial number, asset tag or MAC
  ip_address: z.string().max(45).optional(),
  hostname: z.string().max(255).nullish(),
  mac_address: z.string().max(17).nullish(),
  owner: z.string().max(255).optional(),
  device_type: z.enum(['server', 'workstation', 'network', 'iot', 'mobile', 'unknown']).optional(),
  hardware_vendor: z.string().max(255).optional(),
  os_info: z.record(z.unknown()).optional(),
  is_internet_facing: z.boolean().optional(),
  source: z.enum(['manual', 'scan_active', 'scan_passive']).optional(),
  tenant_id: z.string().uuid().optional(),
})

app.post('/', authMiddleware, requireAction('asset.create'), zValidator('json', createAssetSchema), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const body = c.req.valid('json')

    // Normalize MAC to canonical lowercase colon form; reject non-empty garbage.
    let normalizedMac: string | null | undefined = undefined
    if (body.mac_address != null) {
      normalizedMac = normalizeMac(body.mac_address)
      if (body.mac_address.trim() !== '' && normalizedMac === null) {
        return c.json({ detail: `Invalid mac_address "${body.mac_address}" — expected 12 hex digits, e.g. aa:bb:cc:dd:ee:ff` }, 400)
      }
    }

    const targetTenantId = (user.role === 'superadmin' && body.tenant_id)
      ? body.tenant_id
      : (user.tenantId ?? null)

    const ip = body.ip_address?.trim() || null
    const serial = normalizeSerial(body.serial_number)
    const tag = body.asset_tag?.trim() || null
    if (!ip && !body.hostname?.trim() && !serial && !tag && !normalizedMac) {
      return c.json({ detail: 'Give at least an IP address, a name, a serial number, an asset tag or a MAC address' }, 400)
    }

    // Which asset is it already? The strong keys first (lib/identityEvidence.ts): the serial number
    // (an agent's or a person's) or the asset tag, when exactly one asset has it; then the identity
    // resolver (unscoped: manual assets carry no network scope) by MAC (rule 1) then IP (rule 4),
    // which makes re-POSTing idempotent.
    const tenantAssetCond = targetTenantId ? eq(assets.tenantId, targetTenantId) : isNull(assets.tenantId)
    const strongHits = serial || tag
      ? await db.select({ assetId: assets.assetId }).from(assets).where(and(tenantAssetCond, or(
          ...(serial ? [eq(assets.serialNumber, serial), inArray(assets.assetId, db.select({ id: assetIdentifiers.assetId }).from(assetIdentifiers) // d1-lint-ok: a subquery, not a bound list
            .where(and(eq(assetIdentifiers.kind, 'serial'), eq(assetIdentifiers.value, serial))))] : []),
          ...(tag ? [sql`lower(${assets.assetTag}) = ${tag.toLowerCase()}`] : []),
        ))).limit(2)
      : []
    const resolution = strongHits.length === 1
      ? { assetId: strongHits[0]!.assetId, endAddressId: null }
      : ip || normalizedMac
        ? await resolveAssetIdentity(db, { tenantId: targetTenantId, ip: ip ?? '', rawMac: body.mac_address, hostKey: null, isManualSource: true })
        : { assetId: null, endAddressId: null }
    const [existing] = resolution.assetId
      ? await db.select().from(assets).where(eq(assets.assetId, resolution.assetId)).limit(1)
      : []

    // Preserve scanned device type — only override if existing is unknown or absent
    const existingDeviceKnown = existing?.deviceType && existing.deviceType !== 'unknown'
    const deviceType = existingDeviceKnown ? existing!.deviceType : (body.device_type ?? 'unknown')
    const isInternetFacing = body.is_internet_facing ?? existing?.isInternetFacing ?? false
    const osInfo = (body.os_info ?? existing?.osInfo ?? {}) as Record<string, unknown>
    const hostname = body.hostname ?? existing?.hostname

    // Preserve criticality from scan when device type is unchanged; recompute only
    // when the type improves. Scored from the asset's own facts (no topology).
    const model = ACTIVE_MODEL
    const keepScore = !!existing?.criticalityScore && deviceType === existing.deviceType
    const computedScore = keepScore
      ? existing!.criticalityScore
      : scoreAsset({
          deviceType, deviceTypeSource: existingDeviceKnown ? existing!.deviceTypeSource : 'manual',
          isInternetFacing, internetFacingOverride: existing?.internetFacingOverride ?? null,
          hostname, osInfo, owner: body.owner ?? existing?.owner, agentRole: agentRoleOf(existing?.endpointInventory),
        }, model)
    const computedModel = keepScore ? existing!.criticalityModel : model

    if (existing) {
      // Adopt into My Assets. Leave `source` (last observation method) untouched —
      // a scanned asset keeps showing scan_active/scan_passive after being adopted.
      const updateData: Record<string, unknown> = {
        inMyAssets: true,
        criticalityScore: computedScore,
        criticalityModel: computedModel,
        updatedAt: new Date(),
      }
      if (body.hostname != null) updateData.hostname = body.hostname
      if (body.mac_address != null) updateData.macAddress = normalizedMac
      if (body.owner != null) updateData.owner = body.owner
      // Only write device type if upgrading from unknown; a hand-set type is manual.
      if (body.device_type !== undefined && !existingDeviceKnown) {
        updateData.deviceType = body.device_type
        updateData.deviceTypeSource = 'manual'
      }
      if (body.hardware_vendor != null) updateData.hardwareVendor = body.hardware_vendor
      if (body.os_info !== undefined) {
        updateData.osInfo = { ...(existing.osInfo as Record<string, unknown> ?? {}), ...body.os_info }
      }
      if (body.is_internet_facing !== undefined) updateData.isInternetFacing = body.is_internet_facing
      // An asset listed without an address gets the one the person typed
      if (ip && !existing.ipAddress) updateData.ipAddress = ip
      // The organisation's fields the person filled in (empty ones leave the asset's own)
      {
        const org = organisationUpdate(body, updateData.updatedAt as Date)
        const filled = org.fields.filter((f) => isFilled(org.set[FIELD_COLUMN[f]]))
        for (const f of filled) updateData[FIELD_COLUMN[f]] = org.set[FIELD_COLUMN[f]]
        if (filled.includes('lifecycle')) updateData.lifecycleAt = org.set.lifecycleAt
        const named = [...filled, ...(body.hostname != null ? ['hostname' as const] : []), ...(body.owner != null ? ['owner' as const] : [])]
        if (named.length) updateData.fieldOrigin = fieldOriginUpdate([], originPatch(named, 'manual', updateData.updatedAt as Date))
      }
      // Seed a baseline only if the adopted asset has none — never overwrite one.
      if (!existing.baselineState || Object.keys(existing.baselineState as Record<string, unknown>).length === 0) {
        updateData.baselineState = buildManualBaseline({
          hostname: (updateData.hostname as string | undefined) ?? existing.hostname,
          macAddress: (updateData.macAddress as string | null | undefined) ?? existing.macAddress,
          deviceType: (updateData.deviceType as string | undefined) ?? deviceType,
          isInternetFacing: (updateData.isInternetFacing as boolean | undefined) ?? isInternetFacing,
          osVersion: extractOsVersion((updateData.osInfo as Record<string, unknown> | undefined) ?? osInfo),
        })
      }
      await db.update(assets).set(updateData).where(eq(assets.assetId, existing.assetId))
      // read back after the write: the AFTER trigger of criticality_override may have rewritten criticality_score
      const [updated] = await db.select().from(assets).where(eq(assets.assetId, existing.assetId)).limit(1)
      if (ip) await recordManualAddress(db, { assetId: existing.assetId, tenantId: targetTenantId, ip, mac: normalizedMac ?? null })
      await recordSources(db, [{ assetId: existing.assetId, tenantId: targetTenantId, kind: 'manual', at: new Date() }])
      await rematch(db, existing.assetId)
      return c.json(updated, 200)
    }
    const newOrg = organisationUpdate(body, new Date())
    const newNamed: TrackedField[] = [...newOrg.fields.filter((f) => isFilled(newOrg.set[FIELD_COLUMN[f]])),
      ...(body.hostname ? ['hostname' as const] : []), ...(body.owner ? ['owner' as const] : [])]

    // Create new (rule 6, or rule 5 where a reused unscoped IP had a different MAC)
    if (resolution.endAddressId) {
      await db.update(assetAddresses).set({ endedAt: new Date() }).where(eq(assetAddresses.addressId, resolution.endAddressId))
    }
    const [inserted] = await db
      .insert(assets)
      .values({
        ipAddress: ip,
        hostname: body.hostname ?? null,
        macAddress: normalizedMac ?? null,
        owner: body.owner,
        deviceType,
        deviceTypeSource: 'manual',    // created by hand → user-owned type
        hardwareVendor: body.hardware_vendor,
        osInfo,
        criticalityScore: computedScore,
        criticalityModel: computedModel,
        isInternetFacing,
        baselineState: buildManualBaseline({ hostname: body.hostname, macAddress: normalizedMac, deviceType, isInternetFacing, osVersion: extractOsVersion(osInfo) }),
        source: body.source ?? 'manual',
        inMyAssets: true,              // created by hand → a My Assets member
        tenantId: targetTenantId,
        ...newOrg.set,
        fieldOrigin: originPatch(newNamed, 'manual', new Date()),
      })
      .returning({ assetId: assets.assetId })
    const [asset] = inserted ? await db.select().from(assets).where(eq(assets.assetId, inserted.assetId)).limit(1) : []

    if (asset) {
      if (ip) await recordManualAddress(db, { assetId: asset.assetId, tenantId: targetTenantId, ip, mac: normalizedMac ?? null })
      await recordSources(db, [{ assetId: asset.assetId, tenantId: targetTenantId, kind: 'manual', at: new Date() }])
      await rematch(db, asset.assetId)
    }
    refreshRelationshipsLater(c, targetTenantId)                 // the relationships, in the background
    return c.json(asset, 201)
  } catch (err) {
    console.error('assets POST / error:', err)
    return c.json({ detail: 'Failed to create asset' }, 500)
  }
})

// ── PATCH /:assetId ──────────────────────────────────────────────
const updateAssetSchema = z.object({
  ip_address: z.string().min(1).max(45).optional(),
  hostname: z.string().max(255).optional(),
  mac_address: z.string().max(17).optional(),
  owner: z.string().max(255).optional(),
  device_type: z.enum(['server', 'workstation', 'network', 'iot', 'mobile', 'unknown']).optional(),
  // 'auto' = hand the type back to the system: recomputed now from the stored agent
  // and scan facts (lib/deviceClassify.ts), and scans may change it again later.
  device_type_source: z.literal('auto').optional(),
  hardware_vendor: z.string().max(255).optional(),
  os_info: z.record(z.unknown()).optional(),
  is_internet_facing: z.boolean().optional(),
  // null = stop overriding and let scans infer exposure again
  internet_facing_override: z.boolean().nullable().optional(),
  source: z.enum(['manual', 'scan_active', 'scan_passive']).optional(),
  in_my_assets: z.boolean().optional(),
  // Restore an archived Discovered device (lib/assetLifecycle.ts): shown again, and not archived for
  // another ARCHIVE_DAYS (the job skips a device changed that recently)
  restore: z.literal(true).optional(),
  // Importance set by hand (lib/importance.ts), with a reason; null = automatic again
  importance: z.enum(['low', 'medium', 'high', 'critical']).nullable().optional(),
  importance_reason: z.string().max(300).optional(),
  // When true, merge the edited drift-tracked fields into the existing baseline in
  // the same update, so the edit is not flagged as drift at the next audit.
  update_baseline: z.boolean().optional(),
  ...organisationFields,
})

// ── POST /bulk ─── one value for many assets (the Inventory's selection): owner, location, department or
// status. A person's value, like an edit (field_origin manual: no sensor or tool overwrites it); an empty
// text clears the field. One UPDATE for all; the status's date moves only on the assets whose status
// changes. Then what an edit does: lifecycle audit rows, out-of-service alerts closed, Retired but active,
// and new-device alerts closed once an owner is set.
const bulkSchema = z.object({
  asset_ids: z.array(z.string().uuid()).min(1).max(500),
  owner: z.string().max(255).optional(),
  location: organisationFields.location,
  department: organisationFields.department,
  lifecycle: organisationFields.lifecycle,
  // Importance set by hand for all of them ('auto' = back to the automatic score), with a reason
  importance: z.enum(['low', 'medium', 'high', 'critical', 'auto']).optional(),
  importance_reason: z.string().max(300).optional(),
}).refine((b) => b.owner !== undefined || b.location !== undefined || b.department !== undefined || b.lifecycle !== undefined || b.importance !== undefined,
  { message: 'Choose what to set: owner, location, department, status or importance' })
  .refine((b) => !b.importance || b.importance === 'auto' || (b.importance_reason ?? '').trim().length >= 5,
    { message: 'Say why these assets have this importance (at least 5 characters)' })

// ── POST /ai-identify — ask the AI about these devices now (step 9a) ──
// The AI identifies a device by itself when its evidence changes (services/aiIdentify.ts, after a scan
// upload); this asks again for chosen devices, from what is stored about them: a device not heard lately,
// or to fill the labelled-set evaluation (step 9c). It waits for the answers (up to ~80 s): in the
// background a Worker has only 30 s, which the model outran (2 Dec).
app.post('/ai-identify', authMiddleware, requireAction('asset.edit'),
  zValidator('json', z.object({ asset_ids: z.array(z.string().uuid()).min(1).max(AI_MAX_HOSTS) })), async (c) => {
    try {
      if (!c.env.OPENROUTER_API_KEY) return c.json({ detail: 'The AI is not set up on this server' }, 503)
      const user = c.get('user')
      const db = getDb(c.env)
      const ids = [...new Set(c.req.valid('json').asset_ids)]
      const rows = await db.select({ assetId: assets.assetId, ip: assets.ipAddress }).from(assets)
        .where(and(inJson(assets.assetId, ids), user.role === 'superadmin' ? undefined : eq(assets.tenantId, user.tenantId ?? '00000000-0000-0000-0000-000000000000')))
      if (rows.length !== ids.length) return c.json({ detail: 'Some of these assets were not found' }, 404)
      // a device with no address yet (listed by a register only) has nothing for the AI to go on
      const jobs = rows.filter((r) => r.ip).map((r) => ({ assetId: r.assetId }))
      const answered = await identifyHosts(c.env, jobs, { asked: true })
      return c.json({ asked: jobs.length, answered, skipped: rows.length - jobs.length })
    } catch (err) {
      console.error('assets POST /ai-identify error:', err)
      return c.json({ detail: 'Failed to ask the AI' }, 500)
    }
  })

app.post('/bulk', authMiddleware, requireAction('asset.edit'), zValidator('json', bulkSchema), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const body = c.req.valid('json')
    const ids = [...new Set(body.asset_ids)]
    // only the caller's tenant's assets; a superadmin may edit any
    const rows = await db.select({ assetId: assets.assetId, tenantId: assets.tenantId, lifecycle: assets.lifecycle }).from(assets)
      .where(and(inJson(assets.assetId, ids), user.role === 'superadmin' ? undefined : eq(assets.tenantId, user.tenantId ?? '00000000-0000-0000-0000-000000000000')))
    if (rows.length !== ids.length) return c.json({ detail: 'Some of these assets were not found' }, 404)

    const now = new Date()
    const org = organisationUpdate({ location: body.location, department: body.department, lifecycle: body.lifecycle }, now)
    const set: Record<string, unknown> = { ...org.set, updatedAt: now }
    const touched: TrackedField[] = [...org.fields]
    if (body.owner !== undefined) { set.owner = body.owner.trim() || null; touched.push('owner') }
    // Importance by hand (the trigger of migration 0059 keeps the score at it), or back to automatic
    if (body.importance === 'auto') Object.assign(set, { criticalityOverride: null, criticalityOverrideReason: null, criticalityOverrideBy: null, criticalityOverrideAt: null })
    else if (isImportanceLevel(body.importance)) {
      Object.assign(set, { criticalityOverride: LEVEL_SCORE[body.importance], criticalityOverrideReason: body.importance_reason!.trim(),
        criticalityOverrideBy: user.userId, criticalityOverrideAt: now })
    }
    // the status's date: only where the status changes (Retired but active counts sightings after it)
    if (body.lifecycle !== undefined) set.lifecycleAt = sql`CASE WHEN ${assets.lifecycle} IS NOT ${body.lifecycle} THEN ${now.toISOString()} ELSE ${assets.lifecycleAt} END`
    const kept = touched.filter((f) => isFilled(f === 'owner' ? set.owner : set[FIELD_COLUMN[f]]))
    const cleared = touched.filter((f) => !kept.includes(f))
    set.fieldOrigin = fieldOriginUpdate(cleared, originPatch(kept, 'manual', now))

    const changed = body.lifecycle !== undefined ? rows.filter((r) => r.lifecycle !== body.lifecycle) : []
    await db.batch([
      db.update(assets).set(set as Partial<typeof assets.$inferInsert>).where(inJson(assets.assetId, ids)),
      db.insert(auditLogs).values({
        userId: user.userId, tenantId: rows[0]!.tenantId, actionType: 'asset.bulk_edit', targetEntity: `${ids.length} assets`,
        newState: { asset_ids: ids, ...Object.fromEntries(Object.entries({ owner: body.owner, location: body.location, department: body.department, lifecycle: body.lifecycle,
          importance: body.importance, importance_reason: body.importance && body.importance !== 'auto' ? body.importance_reason : undefined }).filter(([, v]) => v !== undefined)) },
      }),
      // one statement per 16 rows: each row binds 6 values, D1 allows 100 per statement
      ...chunkFor(changed, 6).map((part) => db.insert(auditLogs).values(part.map((r) => ({
        userId: user.userId, tenantId: r.tenantId, actionType: 'asset.lifecycle', targetEntity: r.assetId,
        previousState: { lifecycle: r.lifecycle }, newState: { lifecycle: body.lifecycle },
      })))),
    ] as unknown as Parameters<typeof db.batch>[0])

    try {
      if (body.lifecycle !== undefined && !inServiceValue(body.lifecycle)) await closeOutOfServiceAlerts(db, { assetIds: ids })
      if (changed.length) for (const t of new Set(rows.map((r) => r.tenantId).filter((t): t is string => !!t))) await syncRetiredAlerts(db, t)
      if (body.owner?.trim()) await closeReviewedNewDevices(db, { assetIds: ids })
      // back to automatic: scored again now
      if (body.importance === 'auto') for (const t of new Set(rows.map((r) => r.tenantId))) await rescoreAssets(db, t, ids)
    } catch (err) {
      console.error('assets POST /bulk: alert follow-up failed:', err)
    }
    clearFrameworkCache()
    return c.json({ updated: ids.length, status_changed: changed.length })
  } catch (err) {
    console.error('assets POST /bulk error:', err)
    return c.json({ detail: 'Failed to update the assets' }, 500)
  }
})

app.patch('/:assetId', authMiddleware, requireAction('asset.edit'), zValidator('json', updateAssetSchema), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()
    const body = c.req.valid('json')

    const [existing] = await db
      .select()
      .from(assets)
      .where(eq(assets.assetId, assetId))
      .limit(1)
    if (!existing) {
      return c.json({ detail: 'Asset not found' }, 404)
    }
    if (user.role !== 'superadmin' && existing.tenantId !== user.tenantId) {
      return c.json({ detail: 'Asset not found' }, 404)
    }
    if (body.importance && (body.importance_reason ?? '').trim().length < 5) {
      return c.json({ detail: 'Say why this asset has this importance (at least 5 characters)' }, 400)
    }

    const updateData: Partial<typeof assets.$inferInsert> = { updatedAt: new Date() }
    if (body.ip_address !== undefined) updateData.ipAddress = body.ip_address
    // An emptied name field means "no name" (NULL), so scans can fill it again.
    if (body.hostname !== undefined) updateData.hostname = body.hostname.trim() || null
    if (body.mac_address !== undefined) {
      const nm = normalizeMac(body.mac_address)
      if (body.mac_address.trim() !== '' && nm === null) {
        return c.json({ detail: `Invalid mac_address "${body.mac_address}" — expected 12 hex digits, e.g. aa:bb:cc:dd:ee:ff` }, 400)
      }
      updateData.macAddress = nm
    }
    // An emptied owner field means "no owner" (NULL), like the hostname.
    if (body.owner !== undefined) updateData.owner = body.owner.trim() || null
    // A hand-set device type is user-owned: mark it manual so scans never change it.
    // "Automatic" gives it back: the type is recomputed from what is already stored.
    if (body.device_type_source === 'auto') {
      if (body.device_type !== undefined) return c.json({ detail: 'Send either device_type or device_type_source "auto", not both' }, 400)
      const auto = automaticDeviceType({
        ipAddress: existing.ipAddress, hostname: existing.hostname, macAddress: existing.macAddress,
        hardwareVendor: existing.hardwareVendor, osInfo: existing.osInfo as Record<string, unknown> | null,
        endpointInventory: existing.endpointInventory,
        isInternetFacing: existing.isInternetFacing, internetFacingOverride: existing.internetFacingOverride,
      })
      updateData.deviceType = auto.deviceType
      updateData.deviceTypeSource = auto.deviceTypeSource
      updateData.deviceTypeHint = auto.hint
    } else if (body.device_type !== undefined) {
      updateData.deviceType = body.device_type
      updateData.deviceTypeSource = 'manual'
    }
    if (body.hardware_vendor !== undefined) updateData.hardwareVendor = body.hardware_vendor
    if (body.os_info !== undefined) updateData.osInfo = body.os_info
    // An analyst setting exposure by hand is a confirmation: pin it so the next
    // scan's gateway inference does not flip it back.
    if (body.is_internet_facing !== undefined) {
      updateData.isInternetFacing = body.is_internet_facing
      updateData.internetFacingOverride = body.is_internet_facing
    }
    if (body.internet_facing_override !== undefined) {
      updateData.internetFacingOverride = body.internet_facing_override
      if (body.internet_facing_override !== null) updateData.isInternetFacing = body.internet_facing_override
    }
    if (body.source !== undefined) updateData.source = body.source
    if (body.in_my_assets !== undefined) updateData.inMyAssets = body.in_my_assets
    // Restored, or added to My Assets (which are never archived): no longer archived
    if (body.restore || body.in_my_assets === true) updateData.archivedAt = null
    // What the organisation knows, set by a person: marked 'manual' in field_origin so no sensor or
    // tool overwrites it; a field emptied by a person goes back to whoever reports it next.
    {
      const org = organisationUpdate(body, updateData.updatedAt as Date)
      Object.assign(updateData, org.set)
      const touched: TrackedField[] = [...org.fields, ...(body.hostname !== undefined ? ['hostname' as const] : []), ...(body.owner !== undefined ? ['owner' as const] : [])]
      const kept = touched.filter((f) => isFilled(updateData[FIELD_COLUMN[f]]))
      const cleared = touched.filter((f) => !isFilled(updateData[FIELD_COLUMN[f]]))
      if (touched.length) {
        updateData.fieldOrigin = fieldOriginUpdate(cleared, originPatch(kept, 'manual', updateData.updatedAt as Date))
      }
    }

    // Criticality is computed by the SAME single-asset scorer as the nightly rescore, from the asset's
    // own facts only (no topology). Importance set by hand (body.importance) is kept instead: a trigger
    // (migration 0059) holds criticality_score at the level's score while criticality_override is set.
    if (body.importance !== undefined) {
      if (body.importance === null) {
        updateData.criticalityOverride = null; updateData.criticalityOverrideReason = null
        updateData.criticalityOverrideBy = null; updateData.criticalityOverrideAt = null
      } else {
        updateData.criticalityOverride = LEVEL_SCORE[body.importance]
        updateData.criticalityOverrideReason = body.importance_reason!.trim()
        updateData.criticalityOverrideBy = user.userId
        updateData.criticalityOverrideAt = updateData.updatedAt as Date
      }
    }
    {
      const mergedOsInfo = (body.os_info ?? existing.osInfo ?? {}) as Record<string, unknown>
      const model = ACTIVE_MODEL
      updateData.criticalityScore = scoreAsset({
        deviceType: updateData.deviceType ?? existing.deviceType,
        deviceTypeSource: updateData.deviceTypeSource ?? existing.deviceTypeSource,
        deviceTypeHint: (updateData.deviceTypeHint !== undefined ? updateData.deviceTypeHint : existing.deviceTypeHint) as DeviceTypeHint | null,
        isInternetFacing: updateData.isInternetFacing ?? existing.isInternetFacing,
        internetFacingOverride: updateData.internetFacingOverride !== undefined ? updateData.internetFacingOverride : existing.internetFacingOverride,
        hostname: body.hostname ?? existing.hostname,
        osInfo: mergedOsInfo,
        owner: body.owner !== undefined ? body.owner : existing.owner,
        agentRole: agentRoleOf(existing.endpointInventory),
        personalData: existing.personalData, inventory: existing.endpointInventory,
      }, model)
      updateData.criticalityModel = model
    }

    // Optionally merge the edited drift-tracked fields into the baseline (same
    // UPDATE, no extra query) so the edit is not flagged as drift next audit. Only
    // when a baseline already exists and a tracked field actually changed.
    if (body.update_baseline && existing.baselineState) {
      const edits: { hostname?: string | null; device_type?: string; is_internet_facing?: boolean; mac_address?: string | null } = {}
      if (body.hostname !== undefined && body.hostname !== existing.hostname) edits.hostname = body.hostname
      if (updateData.deviceType !== undefined && updateData.deviceType !== existing.deviceType) edits.device_type = updateData.deviceType
      if (updateData.isInternetFacing !== undefined && updateData.isInternetFacing !== existing.isInternetFacing) edits.is_internet_facing = updateData.isInternetFacing as boolean
      if (updateData.macAddress !== undefined && updateData.macAddress !== existing.macAddress) edits.mac_address = updateData.macAddress as string | null
      if (Object.keys(edits).length > 0) {
        const merged = mergeBaselineFields(existing.baselineState as AssetBaseline, edits)
        if (merged) updateData.baselineState = merged
      }
    }

    const [written] = await db
      .update(assets)
      .set(updateData)
      .where(eq(assets.assetId, assetId))
      .returning({ assetId: assets.assetId })
    if (!written) {
      return c.json({ detail: 'Asset not found after update' }, 404)
    }
    // The AFTER trigger of criticality_override rewrites criticality_score after the UPDATE; RETURNING does not see it.
    const [updated] = await db.select().from(assets).where(eq(assets.assetId, assetId)).limit(1)
    if (!updated) {
      return c.json({ detail: 'Asset not found after update' }, 404)
    }

    // Keep the current address in sync when IP or MAC changes (an asset with no IP has no address row).
    if ((body.ip_address !== undefined || body.mac_address !== undefined) && updated.ipAddress) {
      await recordManualAddress(db, {
        assetId: existing.assetId,
        tenantId: existing.tenantId,
        ip: updated.ipAddress,
        mac: updated.macAddress ?? null,
      })
    }

    // Audit a classification change by an analyst (one row, only when type or source changed).
    if (updateData.deviceType !== undefined
      && (updated.deviceType !== existing.deviceType || updated.deviceTypeSource !== existing.deviceTypeSource)) {
      await db.insert(auditLogs).values({
        userId: user.userId,
        tenantId: existing.tenantId,
        actionType: 'asset.device_type',
        targetEntity: existing.assetId,
        previousState: { device_type: existing.deviceType, device_type_source: existing.deviceTypeSource },
        newState: { device_type: updated.deviceType, device_type_source: updated.deviceTypeSource },
      })
    }

    // Audit a lifecycle change (retired, lost and disposed assets leave the counts, and their
    // open alerts close with them, services/alertHygiene.ts)
    if (body.lifecycle !== undefined && body.lifecycle !== existing.lifecycle) {
      await db.insert(auditLogs).values({
        userId: user.userId,
        tenantId: existing.tenantId,
        actionType: 'asset.lifecycle',
        targetEntity: assetId,
        previousState: { lifecycle: existing.lifecycle },
        newState: { lifecycle: body.lifecycle },
      })
      if (!inServiceValue(body.lifecycle)) {
        try {
          await closeOutOfServiceAlerts(db, { assetIds: [existing.assetId] })
        } catch (err) {
          console.error('assets PATCH: closing the alerts of an out-of-service asset failed:', err)
        }
      }
      // Retired but active: back in service closes it; marked retired opens it only once seen after now
      if (existing.tenantId) await syncRetiredAlerts(db, existing.tenantId).catch((err) => console.error('assets PATCH: Retired but active failed:', err))
    }

    // Audit an importance set by hand or given back to the automatic score
    if (body.importance !== undefined) {
      await db.insert(auditLogs).values({
        userId: user.userId, tenantId: existing.tenantId, actionType: 'asset.importance', targetEntity: assetId,
        previousState: { criticality_score: existing.criticalityScore, override: existing.criticalityOverride != null ? importanceLevel(existing.criticalityOverride) : null },
        newState: { override: body.importance, reason: body.importance ? body.importance_reason : null },
      })
    }

    if (body.restore && existing.archivedAt) {
      await db.insert(auditLogs).values({
        userId: user.userId, tenantId: existing.tenantId, actionType: 'asset.restore', targetEntity: assetId,
        previousState: { archived_at: existing.archivedAt }, newState: { archived_at: null },
      })
    }

    // Audit My Assets add/remove (one row, only when the flag actually changes).
    if (body.in_my_assets !== undefined && body.in_my_assets !== existing.inMyAssets) {
      await db.insert(auditLogs).values({
        userId: user.userId,
        tenantId: existing.tenantId,
        actionType: body.in_my_assets ? 'asset.my_assets_add' : 'asset.my_assets_remove',
        targetEntity: assetId,
        previousState: { in_my_assets: existing.inMyAssets },
        newState: { in_my_assets: body.in_my_assets },
      })
    }

    if (body.hostname !== undefined || body.ip_address !== undefined) await rematch(db, existing.assetId)
    // Added to My Assets or given an owner: the device has been reviewed, so its
    // new-device alert is closed now (not at the nightly run).
    if (body.in_my_assets === true || (body.owner !== undefined && body.owner)) {
      try {
        await closeReviewedNewDevices(db, { assetIds: [existing.assetId] })
      } catch (err) {
        console.error('assets PATCH: closing the new-device alert failed:', err)
      }
    }
    return c.json(updated)
  } catch (err) {
    console.error('assets PATCH error:', err)
    return c.json({ detail: 'Failed to update asset' }, 500)
  }
})

// ── DELETE /:assetId ─────────────────────────────────────────────
app.delete('/:assetId', authMiddleware, requireAction('asset.delete'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()

    const [existing] = await db.select().from(assets).where(eq(assets.assetId, assetId)).limit(1)
    if (!existing) {
      return c.json({ detail: 'Asset not found' }, 404)
    }
    if (user.role !== 'superadmin' && (!user.tenantId || existing.tenantId !== user.tenantId)) {
      return c.json({ detail: 'Asset not found' }, 404)
    }

    // The asset's entries leave the Discovery log too (lib/scanLog.ts): the records
    // that mention one of its IPs are read, and its host entries are removed from them
    // (records left with no hosts are deleted). Matching needs the asset's IP AND MAC.
    const addrRows = await db.select({ ipAddress: assetAddresses.ipAddress, macAddress: assetAddresses.macAddress })
      .from(assetAddresses).where(eq(assetAddresses.assetId, assetId))
    const ips = [...new Set([existing.ipAddress, ...addrRows.map(a => a.ipAddress)].filter((ip): ip is string => !!ip))]
    const macs = [existing.macAddress, ...addrRows.map(a => a.macAddress)]
    const logRows = ips.length
      ? await db.select({ scanId: scanResults.scanId, status: scanResults.status, rawResults: scanResults.rawResults })
          .from(scanResults)
          .where(and(
            existing.tenantId ? eq(scanResults.tenantId, existing.tenantId) : isNull(scanResults.tenantId),
            sql`${scanResults.scanType} NOT IN ('sbom', 'inventory')`,
            // a host entry of the record carries one of the IPs (jsonb @> [{ip}])
            sql`EXISTS (SELECT 1 FROM json_each(${scanResults.rawResults}) h WHERE json_type(h.value) = 'object' AND json_extract(h.value, '$.ip') IN ${jsonList(ips)})`,
          ))
      : []
    const purge = planScanLogPurge(logRows, { ips, macs })

    // Reparent any topology node whose parent is THIS asset's node to NULL (root)
    // BEFORE the cascade removes that node — parent_node_id has no FK, so otherwise
    // the children dangle (parity with the merge reparent). One batch, so the asset
    // and its log entries go together: 1 (lookup) + 2 (addresses, log) + 1 (batch).
    await db.batch([
      db.update(topologyNodes).set({ parentNodeId: null }).where(
        inArray( // d1-lint-ok: a subquery, not a bound list
          topologyNodes.parentNodeId,
          db.select({ nodeId: topologyNodes.nodeId }).from(topologyNodes).where(eq(topologyNodes.assetId, assetId)),
        ),
      ),
      db.delete(assets).where(eq(assets.assetId, assetId)),
      ...purge.updates.map(u => db.update(scanResults)
        .set({ rawResults: u.rawResults, hostsDiscovered: u.hostsDiscovered })
        .where(eq(scanResults.scanId, u.scanId))),
      ...(purge.deletes.length ? [db.delete(scanResults).where(inJson(scanResults.scanId, purge.deletes))] : []),
    ] as unknown as Parameters<typeof db.batch>[0])
    // The cascade removed its SBOM rows; the SBOM file in R2 goes too (best effort).
    await c.env.REPORTS_BUCKET.delete(sbomObjectKey(assetId)).catch(() => {})
    await audit(db, c, { userId: user.userId, tenantId: existing.tenantId, actionType: 'asset.delete', targetEntity: assetId,
      previousState: { ip: existing.ipAddress, mac: existing.macAddress, hostname: existing.hostname, device_type: existing.deviceType } })
    refreshRelationshipsLater(c, existing.tenantId)                 // the relationships, in the background

    return c.json({
      message: 'Asset deleted',
      discovery_entries_removed: purge.entriesRemoved,
      discovery_records_deleted: purge.deletes.length,
    })
  } catch (err) {
    console.error('assets DELETE error:', err)
    return c.json({ detail: 'Failed to delete asset' }, 500)
  }
})

// ── POST /:assetId/baseline ──────────────────────────────────────
app.post('/:assetId/baseline', authMiddleware, requireAction('asset.edit'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()

    const [existing] = await db.select().from(assets).where(eq(assets.assetId, assetId)).limit(1)
    if (!existing) {
      return c.json({ detail: 'Asset not found' }, 404)
    }
    if (user.role !== 'superadmin' && existing.tenantId !== user.tenantId) {
      return c.json({ detail: 'Asset not found' }, 404)
    }

    const osInfo = existing.osInfo as Record<string, unknown> | null
    const snapshot = buildBaseline({
      ports:            extractPorts(osInfo),
      osInfo,
      hostname:         existing.hostname,
      macAddress:       existing.macAddress,
      isInternetFacing: existing.isInternetFacing,
      deviceType:       existing.deviceType,
      autoSet:          false,
      portsKnown:       portsKnownFor(existing),
      inventory:        existing.endpointInventory,
    })
    // What it accepts, listed before the person confirms (?dry_run=1 / { dry_run: true })
    const changes = baselineDiff(existing.baselineState as AssetBaseline | null, snapshot)
    const body = await c.req.json().catch(() => ({})) as { dry_run?: boolean }
    if (body.dry_run || c.req.query('dry_run') === '1') return c.json({ dry_run: true, changes, had_baseline: !!existing.baselineState })

    const now = new Date()
    const [[updated]] = await db.batch([
      db.update(assets).set({ baselineState: snapshot, updatedAt: now }).where(eq(assets.assetId, assetId)).returning(),
      db.insert(auditLogs).values({
        userId: user.userId, tenantId: existing.tenantId, actionType: 'asset.drift_baseline', targetEntity: assetId,
        previousState: existing.baselineState as Record<string, unknown> | null, newState: { changes },
      }),
      ...(changes.length ? [db.insert(assetDrift).values(changes.map((ch) => ({
        assetId, tenantId: existing.tenantId, field: ch.field, fromValue: ch.from, toValue: ch.to,
        source: 'person', outcome: 'accepted', userId: user.userId, at: now,
      })))] : []),
    ] as unknown as Parameters<typeof db.batch>[0]) as unknown as [[typeof assets.$inferSelect | undefined]]

    return c.json({ message: 'Drift baseline set', baseline_state: updated?.baselineState ?? null, changes })
  } catch (err) {
    console.error('assets POST baseline error:', err)
    return c.json({ detail: 'Failed to set baseline' }, 500)
  }
})

// ── POST /rescore ─── Bulk re-score tenant assets (scope=my_assets optional) ──
// Scores with the active formula (v2); a score still stored from v1 is rewritten.
// Endpoint posture is refreshed from stored inventories in the same pass.
app.post('/rescore', authMiddleware, requireAction('asset.rescore'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)

    if (!user.tenantId && user.role !== 'superadmin') {
      return c.json({ detail: 'User has no tenant assigned' }, 400)
    }

    const tenantId = user.role === 'superadmin'
      ? (c.req.query('tenant_id') ?? user.tenantId ?? null)
      : user.tenantId!

    // scope=my_assets / scope=discovered restrict by in_my_assets (same query count).
    const myAssetsOnly = c.req.query('scope') === 'my_assets'
    const discoveredOnly = c.req.query('scope') === 'discovered'
    const { scanned, changes, model, scoresChanged } = await rescoreAssets(db, tenantId, undefined, { myAssetsOnly, discoveredOnly })
    // CVE alerts take the new criticality now, not at each computer's next SBOM upload
    const alertsRescored = tenantId ? await refreshCveAlertScores(db, { tenantId }) : 0
    const changed = changes.length
    const noun = myAssetsOnly ? 'My Assets' : discoveredOnly ? 'discovered assets' : 'assets'
    // Say what moved: scores first; other refreshes (suggestion, posture, formula tag) apart.
    const refreshed = changed - scoresChanged
    const message = (changed === 0
      ? `Rescored ${scanned} ${noun}: all scores were already up to date`
      : `Rescored ${scanned} ${noun}: ${scoresChanged} score${scoresChanged === 1 ? '' : 's'} changed`
        + (refreshed ? `, ${refreshed} other asset${refreshed === 1 ? '' : 's'} refreshed (type suggestion, posture or formula)` : ''))
      + (alertsRescored ? `; ${alertsRescored} CVE alert risk score${alertsRescored === 1 ? '' : 's'} updated` : '')
    return c.json({ updated: changed, scanned, changed, scores_changed: scoresChanged, alert_scores_changed: alertsRescored, model, message })
  } catch (err) {
    console.error('assets POST /rescore error:', err)
    return c.json({ detail: 'Failed to rescore assets' }, 500)
  }
})

// ── GET /:assetId/score ─── Score breakdown for one asset ─────────
// Score, factors (with sources), breakdown, confidence and unknowns from the active
// formula; stored_model says which formula produced the stored score.
app.get('/:assetId/score', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()

    const [asset] = await db.select().from(assets).where(eq(assets.assetId, assetId)).limit(1)
    if (!asset) return c.json({ detail: 'Asset not found' }, 404)
    if (user.role !== 'superadmin' && asset.tenantId !== user.tenantId) {
      return c.json({ detail: 'Asset not found' }, 404)
    }

    const detail = scoreDetail(scoreInputOf(asset), ACTIVE_MODEL)
    // set by hand (Importance override): the level shown, who set it and why; the automatic result stays below it
    let override = null
    if (asset.criticalityOverride != null) {
      const [by] = asset.criticalityOverrideBy
        ? await db.select({ username: users.username }).from(users).where(eq(users.userId, asset.criticalityOverrideBy)).limit(1) : []
      override = { level: importanceLevel(asset.criticalityOverride), score: asset.criticalityOverride, reason: asset.criticalityOverrideReason,
        by: by?.username ?? null, at: asset.criticalityOverrideAt }
    }
    return c.json({ ...detail, asset_id: assetId, model: ACTIVE_MODEL, stored_model: asset.criticalityModel,
      stored_score: asset.criticalityScore, stored_level: importanceLevel(asset.criticalityScore), override })
  } catch (err) {
    console.error('assets GET /:assetId/score error:', err)
    return c.json({ detail: 'Failed to compute score' }, 500)
  }
})

// ── POST /:assetId/rescore ─── recompute ONE asset's criticality ──
// Uses the same scorer as the bulk run, so per-asset == bulk.
// Scored from the asset's own facts (no topology). Writes only when something changed.
// Subrequests: 1 (asset) + 1 (re-read) + 1 (update, only if changed). Action: asset.rescore.
app.post('/:assetId/rescore', authMiddleware, requireAction('asset.rescore'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()
    if (!z.string().uuid().safeParse(assetId).success) return c.json({ detail: 'Invalid asset id' }, 400)

    const [row] = await db.select().from(assets).where(eq(assets.assetId, assetId)).limit(1)
    if (!row) return c.json({ detail: 'Asset not found' }, 404)
    if (user.role !== 'superadmin' && row.tenantId !== user.tenantId) {
      return c.json({ detail: 'Asset not found' }, 404)
    }

    const previous = row.criticalityScore
    const { changes, model } = await rescoreAssets(db, row.tenantId, [assetId])
    const alertsRescored = await refreshCveAlertScores(db, { assetIds: [assetId] })
    const current = changes[0]?.score ?? previous
    return c.json({ changed: current !== previous, previous, current, model, alert_scores_changed: alertsRescored })
  } catch (err) {
    console.error('assets POST /:assetId/rescore error:', err)
    return c.json({ detail: 'Failed to rescore asset' }, 500)
  }
})

// ── POST /import ─── CSV bulk import ─────────────────────────────
function parseCSVRow(line: string): string[] {
  const result: string[] = []
  let current = ''
  let inQuotes = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') { current += '"'; i++ }
      else { inQuotes = !inQuotes }
    } else if (ch === ',' && !inQuotes) {
      result.push(current.trim())
      current = ''
    } else {
      current += ch
    }
  }
  result.push(current.trim())
  return result
}

const VALID_DEVICE_TYPES = new Set(['server', 'workstation', 'network', 'iot', 'mobile', 'unknown'])

app.post('/import', authMiddleware, requireAction('asset.import'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)

    const targetTenantId = user.role === 'superadmin'
      ? (c.req.query('tenant_id') || user.tenantId || null)
      : (user.tenantId ?? null)
    const csvModel = ACTIVE_MODEL

    let formData: FormData
    try {
      formData = await c.req.formData()
    } catch {
      return c.json({ detail: 'Request must be multipart/form-data' }, 400)
    }

    const file = formData.get('file') as File | null
    if (!file || file.size === 0) {
      return c.json({ detail: 'No CSV file provided' }, 400)
    }
    // the same ceiling as a spreadsheet integration (lib/spreadsheet.ts): read before it is split into rows
    if (file.size > MAX_FILE_BYTES) {
      return c.json({ detail: `The CSV is too large (${Math.round(MAX_FILE_BYTES / 1024 / 1024)} MB at most)` }, 413)
    }

    const text = await file.text()
    const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean)

    if (lines.length < 2) {
      return c.json({ detail: 'CSV must have a header row and at least one data row' }, 400)
    }

    const headers = parseCSVRow(lines[0]!).map(h => h.toLowerCase().replace(/\s+/g, '_'))

    if (!headers.includes('ip_address')) {
      return c.json({ detail: 'CSV must include an "ip_address" column' }, 400)
    }

    type ParsedRow = {
      rowNum: number
      ipAddress: string
      hostname?: string
      macAddress?: string
      owner?: string
      deviceType: 'server' | 'workstation' | 'network' | 'iot' | 'mobile' | 'unknown'
      /** The row named a valid device type (an empty or unknown cell leaves the asset's own). */
      deviceTypeGiven: boolean
      hardwareVendor?: string
      osInfo: Record<string, unknown>
      criticalityScore: number
      isInternetFacing: boolean
      /** The is_internet_facing cell was filled in (an empty cell leaves the asset's own). */
      internetFacingGiven: boolean
    }

    const parsed: ParsedRow[] = []
    const errors: string[] = []

    for (let i = 1; i < lines.length; i++) {
      const cols = parseCSVRow(lines[i]!)
      const row: Record<string, string> = {}
      headers.forEach((h, idx) => { row[h] = cols[idx] ?? '' })

      const ipAddress = row['ip_address']
      if (!ipAddress || !/^[\d.:/a-fA-F]+$/.test(ipAddress)) {
        errors.push(`Row ${i + 1}: invalid or missing ip_address`)
        continue
      }

      const deviceTypeRaw = row['device_type']?.trim().toLowerCase()
      const deviceTypeGiven = VALID_DEVICE_TYPES.has(deviceTypeRaw ?? '') && deviceTypeRaw !== 'unknown'
      const deviceType = (deviceTypeGiven ? deviceTypeRaw : 'unknown') as ParsedRow['deviceType']
      const internetFacingGiven = (row['is_internet_facing'] ?? '').trim() !== ''
      const isInternetFacing = row['is_internet_facing']?.trim().toLowerCase() === 'true'

      const osInfo: Record<string, unknown> = {}
      if (row['os_name']) osInfo.name = row['os_name']
      if (row['os_version']) osInfo.version = row['os_version']
      if (row['open_ports']) {
        osInfo.ports = row['open_ports'].split(/[\s,]+/).map(p => p.trim()).filter(Boolean)
      }

      // Normalize MAC; a non-empty invalid value is skipped with a per-row
      // warning rather than failing the whole row.
      let macAddress: string | undefined = undefined
      const rawMac = row['mac_address']
      if (rawMac && rawMac.trim() !== '') {
        const nm = normalizeMac(rawMac)
        if (nm === null) {
          errors.push(`Row ${i + 1}: invalid mac_address "${rawMac}" — skipped`)
        } else {
          macAddress = nm
        }
      }

      const criticalityScore = scoreAsset({
        deviceType,
        deviceTypeSource: deviceTypeGiven ? 'manual' : 'auto',
        isInternetFacing,
        hostname: row['hostname'] || undefined,
        osInfo,
        owner: row['owner'] || undefined,
      }, csvModel)

      parsed.push({
        rowNum: i + 1,
        ipAddress,
        hostname: row['hostname'] || undefined,
        macAddress,
        owner: row['owner'] || undefined,
        deviceType,
        deviceTypeGiven,
        hardwareVendor: row['hardware_vendor'] || undefined,
        osInfo,
        criticalityScore,
        isInternetFacing,
        internetFacingGiven,
      })
    }

    if (parsed.length === 0) {
      return c.json({ imported: 0, updated: 0, errors })
    }

    // Batched identity resolution (prefetch → resolve in memory → db.batch), so a
    // large CSV stays within the Worker subrequest limit instead of ~3 queries per
    // row. Unscoped (manual): the same rules as a manual add (resolveAssetIdentity): MAC (rule 1,
    // including MACs an agent reported for its machine and ended addresses), then IP (rule 4, also
    // the one scanned device at that IP); idempotent on re-import. The in-memory working store lets
    // duplicate rows in one CSV dedupe. A shared virtual MAC (VRRP, VMware host-only) counts as none.
    const csvMacs = [...new Set(parsed.map(r => identityMac(r.macAddress ?? null).mac).filter((m): m is string => !!m))]
    const csvIps = [...new Set(parsed.map(r => r.ipAddress))]
    const prefetch = await prefetchIdentity(db, targetTenantId, csvMacs, csvIps, [])
    // Whether each prefetched asset already has a baseline (to fill-if-null on adopt).
    const assetHasBaseline = new Map(prefetch.assets.map(a => [a.assetId, a.hasBaseline]))

    type WAddr = CandidateAddress & { ended: boolean }
    const workAddrs: WAddr[] = prefetch.addresses.map(a => ({
      addressId: a.addressId, assetId: a.assetId, networkKey: a.networkKey,
      ipAddress: a.ipAddress, macAddress: a.macAddress, assetDeviceType: a.deviceType, ended: false,
    }))

    // Build per-row statement groups against the in-memory working store.
    const perRow: { row: typeof parsed[number]; kind: 'insert' | 'update'; assetId: string; stmts: unknown[] }[] = []
    for (const r of parsed) {
      const now = new Date()
      const { mac, macClass } = identityMac(r.macAddress ?? null)
      const usableMac = macClass === 'global' || macClass === 'local'
      const macAddresses = (usableMac && mac) ? workAddrs.filter(w => !w.ended && w.macAddress === mac) : []
      // A typed IP may also match the one device a scan or agent holds it for (lib/identity.ts)
      const netIpAddresses = manualIpCandidates(workAddrs.filter(w => !w.ended), r.ipAddress, usableMac ? mac : null)
      const agentMacAssetIds = macClass === 'global' && mac
        ? [...new Set((prefetch.agentMacs ?? []).filter(a => a.mac === mac).map(a => a.assetId))] : []
      const pastMacAddresses = macClass === 'global' && mac
        ? (prefetch.pastMacAddresses ?? []).filter(a => a.macAddress === mac)
            .map(a => ({ addressId: a.addressId, assetId: a.assetId, networkKey: a.networkKey, ipAddress: a.ipAddress, macAddress: a.macAddress, assetDeviceType: a.deviceType }))
        : []
      const decision = matchAsset({ macClass, mac, ip: r.ipAddress, hostKey: null, networkKey: null },
        { macAddresses, hostKeyAssetIds: [], netIpAddresses, agentMacAssetIds, pastMacAddresses })
      const stmts: unknown[] = []
      if (decision.assetId) {
        stmts.push(db.update(assets).set({
          // Empty cells never overwrite; criticality is recomputed after the batch (lib/csvImport.ts)
          ...matchedRowFields(r),
          inMyAssets: true,          // adopt the matched asset; leave source alone
          // Seed a baseline only if the adopted asset has none — never overwrite.
          ...(assetHasBaseline.get(decision.assetId) ? {} : { baselineState: buildManualBaseline({ hostname: r.hostname, macAddress: r.macAddress, deviceType: r.deviceType, isInternetFacing: r.isInternetFacing, osVersion: extractOsVersion(r.osInfo) }) }),
          ...(targetTenantId ? { tenantId: targetTenantId } : {}),
          ipAddress: r.ipAddress,
          updatedAt: now,
        }).where(eq(assets.assetId, decision.assetId)))
        assetHasBaseline.set(decision.assetId, true)   // another CSV row won't re-seed it
        const mine = workAddrs.filter(w => !w.ended && w.assetId === decision.assetId)
        const { addressId: targetId } = manualAddressTarget(mine, r.ipAddress)
        const curAddr = targetId ? mine.find(w => w.addressId === targetId) : undefined
        if (curAddr) {
          const filledMac = curAddr.macAddress ?? r.macAddress ?? null
          stmts.push(db.update(assetAddresses).set({ ipAddress: r.ipAddress, lastSeen: now, macAddress: filledMac }).where(eq(assetAddresses.addressId, curAddr.addressId)))
          curAddr.ipAddress = r.ipAddress; curAddr.macAddress = filledMac
        } else {
          const nid = crypto.randomUUID()
          stmts.push(db.insert(assetAddresses).values({ addressId: nid, assetId: decision.assetId, tenantId: targetTenantId, networkKey: null, ipAddress: r.ipAddress, macAddress: r.macAddress ?? null, firstSeen: now, lastSeen: now }))
          workAddrs.unshift({ addressId: nid, assetId: decision.assetId, networkKey: null, ipAddress: r.ipAddress, macAddress: r.macAddress ?? null, assetDeviceType: r.deviceType, ended: false })
        }
        perRow.push({ row: r, kind: 'update', assetId: decision.assetId, stmts })
      } else {
        const newAssetId = crypto.randomUUID()
        if (decision.rule === 5) {
          stmts.push(db.update(assetAddresses).set({ endedAt: now }).where(eq(assetAddresses.addressId, decision.endAddressId)))
          const w = workAddrs.find(x => !x.ended && x.addressId === decision.endAddressId); if (w) w.ended = true
        }
        stmts.push(db.insert(assets).values({ assetId: newAssetId, ipAddress: r.ipAddress, hostname: r.hostname ?? null, macAddress: r.macAddress ?? null, owner: r.owner, deviceType: r.deviceType, deviceTypeSource: r.deviceTypeGiven ? 'manual' as const : 'auto' as const, hardwareVendor: r.hardwareVendor, osInfo: Object.keys(r.osInfo).length > 0 ? r.osInfo : {}, criticalityScore: r.criticalityScore, criticalityModel: csvModel, isInternetFacing: r.isInternetFacing, baselineState: buildManualBaseline({ hostname: r.hostname, macAddress: r.macAddress, deviceType: r.deviceType, isInternetFacing: r.isInternetFacing, osVersion: extractOsVersion(r.osInfo) }), source: 'manual' as const, inMyAssets: true, tenantId: targetTenantId }))
        const nid = crypto.randomUUID()
        stmts.push(db.insert(assetAddresses).values({ addressId: nid, assetId: newAssetId, tenantId: targetTenantId, networkKey: null, ipAddress: r.ipAddress, macAddress: r.macAddress ?? null, firstSeen: now, lastSeen: now }))
        workAddrs.unshift({ addressId: nid, assetId: newAssetId, networkKey: null, ipAddress: r.ipAddress, macAddress: r.macAddress ?? null, assetDeviceType: r.deviceType, ended: false })
        perRow.push({ row: r, kind: 'insert', assetId: newAssetId, stmts })
      }
    }

    // Execute in chunks of ~100 statements (one db.batch = one subrequest), without
    // splitting a row. On a chunk failure, retry its rows individually for isolation.
    let imported = 0
    let updated = 0
    const commit = (g: typeof perRow[number]) => { if (g.kind === 'insert') imported++; else updated++ }
    const flush = async (groups: typeof perRow) => {
      if (groups.length === 0) return
      const stmts = groups.flatMap(g => g.stmts)
      try {
        await db.batch(stmts as [unknown, ...unknown[]] as Parameters<typeof db.batch>[0])
        for (const g of groups) commit(g)
      } catch (e) {
        if (!isUniqueViolation(e)) { for (const g of groups) errors.push(`Row ${g.row.rowNum} (${g.row.ipAddress}): ${(e as Error).message}`); return }
        for (const g of groups) {
          try { await db.batch(g.stmts as [unknown, ...unknown[]] as Parameters<typeof db.batch>[0]); commit(g) }
          catch (err) { errors.push(`Row ${g.row.rowNum} (${g.row.ipAddress}): ${(err as Error).message}`) }
        }
      }
    }
    let curGroups: typeof perRow = []
    let curCount = 0
    for (const g of perRow) {
      if (curCount > 0 && curCount + g.stmts.length > 100) { await flush(curGroups); curGroups = []; curCount = 0 }
      curGroups.push(g); curCount += g.stmts.length
    }
    await flush(curGroups)

    // Matched assets: criticality from their own facts with the row's changes applied
    const matchedIds = [...new Set(perRow.filter(g => g.kind === 'update').map(g => g.assetId))]
    if (matchedIds.length > 0) await rescoreAssets(db, targetTenantId, matchedIds)
    // "Seen by": listed in the organisation's spreadsheet (a listing, not a sighting)
    const listedIds = [...new Set(perRow.map(g => g.assetId))]
    for (let i = 0; i < listedIds.length; i += 500) {
      await recordSources(db, listedIds.slice(i, i + 500).map(assetId => ({ assetId, tenantId: targetTenantId, kind: 'spreadsheet' as const, at: new Date() })))
    }
    if (imported > 0) refreshRelationshipsLater(c, targetTenantId)
    return c.json({ imported, updated, errors })
  } catch (err) {
    console.error('assets POST /import error:', err)
    return c.json({ detail: 'Failed to import assets' }, 500)
  }
})

// ── GET /:assetId/baseline ───────────────────────────────────────
app.get('/:assetId/baseline', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const user = c.get('user')
    const db = getDb(c.env)
    const { assetId } = c.req.param()

    const [asset] = await db
      .select({ assetId: assets.assetId, baselineState: assets.baselineState, updatedAt: assets.updatedAt })
      .from(assets)
      .where(eq(assets.assetId, assetId))
      .limit(1)

    if (!asset) {
      return c.json({ detail: 'Asset not found' }, 404)
    }
    if (user.role !== 'superadmin' && user.tenantId) {
      const [full] = await db.select({ tenantId: assets.tenantId }).from(assets).where(eq(assets.assetId, assetId)).limit(1)
      if (full && full.tenantId !== user.tenantId) {
        return c.json({ detail: 'Asset not found' }, 404)
      }
    }

    return c.json({ asset_id: asset.assetId, baseline_state: asset.baselineState, updated_at: asset.updatedAt })
  } catch (err) {
    console.error('assets GET baseline error:', err)
    return c.json({ detail: 'Failed to fetch baseline' }, 500)
  }
})

// Whether this user may see this asset: the platform superadmin any, everyone else their own
// tenant's (a user without a tenant none).
async function assetVisible(db: ReturnType<typeof getDb>, user: { role: string; tenantId?: string | null }, assetId: string): Promise<boolean> {
  if (!/^[0-9a-f-]{36}$/i.test(assetId)) return false
  const [asset] = await db.select({ tenantId: assets.tenantId }).from(assets).where(eq(assets.assetId, assetId)).limit(1)
  return !!asset && (user.role === 'superadmin' || (!!user.tenantId && asset.tenantId === user.tenantId))
}

// ── GET /:assetId/sbom-scan-status ─── frontend polls this after triggering ───
app.get('/:assetId/sbom-scan-status', authMiddleware, requireAction('sbom.view'), async (c) => {
  try {
    const db = getDb(c.env)
    const { assetId } = c.req.param()
    if (!await assetVisible(db, c.get('user'), assetId)) return c.json({ detail: 'Asset not found' }, 404)
    const [row] = await db
      .select({
        scanId:    scanResults.scanId,
        status:    scanResults.status,
        failureReason: scanResults.failureReason,
        startedAt: scanResults.startedAt,
        completedAt: scanResults.completedAt,
        networkInfo: scanResults.networkInfo,
      })
      .from(scanResults)
      .where(and(eq(scanResults.subnet, assetId), eq(scanResults.scanType, 'sbom')))
      .orderBy(descPg(scanResults.startedAt))
      .limit(1)
    if (!row) return c.json({ status: 'none' })
    return c.json({
      scan_id:      row.scanId,
      status:       row.status,
      started_at:   row.startedAt,
      completed_at: row.completedAt,
      failure_reason: row.failureReason,
      // full | quick for runs of agents 2.2.6+ (see sboms /agent-start), else null
      mode:         (row.networkInfo as { sbom_mode?: string } | null)?.sbom_mode ?? null,
    })
  } catch (err) {
    console.error('sbom-scan-status error:', err)
    return c.json({ detail: 'Failed to fetch SBOM scan status' }, 500)
  }
})

// ── GET /:assetId/inventory-job-status ─── frontend polls this after "Collect inventory" ───
app.get('/:assetId/inventory-job-status', authMiddleware, requireAction('asset.view'), async (c) => {
  try {
    const db = getDb(c.env)
    const { assetId } = c.req.param()
    if (!await assetVisible(db, c.get('user'), assetId)) return c.json({ detail: 'Asset not found' }, 404)
    const [row] = await db
      .select({ scanId: scanResults.scanId, status: scanResults.status, failureReason: scanResults.failureReason,
        startedAt: scanResults.startedAt, completedAt: scanResults.completedAt })
      .from(scanResults)
      .where(and(eq(scanResults.subnet, assetId), eq(scanResults.scanType, 'inventory')))
      .orderBy(descPg(scanResults.startedAt))
      .limit(1)
    if (!row) return c.json({ status: 'none' })
    return c.json({ scan_id: row.scanId, status: row.status, started_at: row.startedAt,
      completed_at: row.completedAt, failure_reason: row.failureReason })
  } catch (err) {
    console.error('inventory-job-status error:', err)
    return c.json({ detail: 'Failed to fetch inventory job status' }, 500)
  }
})

// ── POST /:assetId/collect-inventory ────────────────────────────
// Queues an inventory job for the agent installed ON this asset, like scan-sbom. The agent
// (2.3.0+) picks it up via GET /scans/pending and posts its inventory; any inventory from
// that agent completes its open jobs (agents POST /:agentId/inventory).
app.post('/:assetId/collect-inventory', authMiddleware, requireAction('asset.inventory.collect'), async (c) => {
  try {
    const user = c.get('user')
    const db   = getDb(c.env)
    const { assetId } = c.req.param()

    const [asset] = await db
      .select({ assetId: assets.assetId, tenantId: assets.tenantId })
      .from(assets).where(eq(assets.assetId, assetId)).limit(1)
    if (!asset) return c.json({ detail: 'Asset not found' }, 404)
    if (user.role !== 'superadmin' && asset.tenantId !== user.tenantId) {
      return c.json({ detail: 'Asset not found' }, 404)
    }

    const [agent] = await db
      .select({ agentId: agents.agentId, kind: agents.kind, lastHeartbeat: agents.lastHeartbeat })
      .from(agents)
      // Not a network agent on the same machine (it reports no inventory): the computer's own agent,
      // even when the network agent checked in last (lab-ubuntu runs both, 28 Dec).
      .where(and(eq(agents.hostAssetId, assetId), isNull(agents.retiredAt), ne(agents.kind, 'network')))
      .orderBy(descPg(agents.lastHeartbeat))
      .limit(1)
    if (!agent) {
      return c.json({ detail: 'No EagleEye agent is installed on this device, so it cannot collect an inventory. '
        + 'Install the agent on it (its first inventory links the agent to this asset).' }, 409)
    }
    // Its settings rule it out (Agents page): say so instead of the agent declining it.
    const inventoryRefusal = jobRefusal((await agentPolicy(db, agent.agentId))?.resolved.effective ?? {}, 'inventory')
    if (inventoryRefusal) return c.json({ detail: `${inventoryRefusal} Change it on the Agents page.` }, 409)

    // One job at a time: a queued or running one already brings a fresh inventory.
    const [open] = await db.select({ scanId: scanResults.scanId, status: scanResults.status }).from(scanResults)
      .where(and(eq(scanResults.subnet, assetId), eq(scanResults.scanType, 'inventory'),
        inJson(scanResults.status, ['pending', 'running'])))
      .limit(1)
    if (open) {
      return c.json({ scan_id: open.scanId, status: open.status,
        message: 'An inventory of this device is already on its way.' }, 202)
    }

    const [scan] = await db.insert(scanResults).values({
      agentId:   agent.agentId,
      tenantId:  asset.tenantId,
      scanType:  'inventory',
      subnet:    assetId,
      status:    'pending',
      rawResults: [],
    }).returning({ scanId: scanResults.scanId })
    if (!scan) return c.json({ detail: 'Failed to create the inventory job' }, 500)

    return c.json({
      scan_id: scan.scanId,
      status:  'pending',
      message: agent.kind === 'mobile'
        ? (agentLiveness(agent.lastHeartbeat, agent.kind) === 'offline'
          ? 'Inventory requested. The phone has not checked in for over 6 hours: open the EagleEye app on it (the job waits 2 hours).'
          : 'Inventory requested. The phone sends it within 15 minutes, at its next check-in, or within 30 seconds while its EagleEye app is open.')
        : agentLiveness(agent.lastHeartbeat, agent.kind) === 'online'
          ? 'Inventory requested. The agent on this device sends it within a minute.'
          : 'The agent on this device is offline. It collects the inventory if it reconnects within 30 minutes.',
    }, 202)
  } catch (err) {
    console.error('collect-inventory error:', err)
    return c.json({ detail: 'Failed to request an inventory' }, 500)
  }
})

// ── POST /:assetId/scan-sbom ────────────────────────────────────
// Queues an SBOM job for the EagleEye agent installed ON this asset (agents.host_asset_id,
// set when the agent's inventory is bound to it). The agent picks it up via GET /scans/pending,
// runs Syft and Grype on its own machine and posts to /sboms/ingest and /sboms/ingest-cve.
// Which folders it scans is the agent's own setting; the dashboard cannot choose a path.
app.post('/:assetId/scan-sbom', authMiddleware, requireAction('sbom.scan'), async (c) => {
    try {
      const user = c.get('user')
      const db   = getDb(c.env)
      const { assetId } = c.req.param()

      // Verify asset exists and belongs to user's tenant
      const [asset] = await db
        .select({ assetId: assets.assetId, tenantId: assets.tenantId })
        .from(assets).where(eq(assets.assetId, assetId)).limit(1)
      if (!asset) return c.json({ detail: 'Asset not found' }, 404)
      if (user.role !== 'superadmin' && asset.tenantId !== user.tenantId) {
        return c.json({ detail: 'Asset not found' }, 404)
      }

      // The agent installed on this machine (not retired). Same 2-minute heartbeat
      // threshold as the notifications system decides whether it is online.
      const [agent] = await db
        .select({
          agentId: agents.agentId,
          kind: agents.kind,
          online: sql<boolean>`(${agents.lastHeartbeat} > ${isoShift('-2 minutes')})`.mapWith(Boolean),
        })
        .from(agents)
        // Not a network agent on the same machine (it builds no SBOM): the computer's own agent,
        // even when the network agent checked in last (lab-ubuntu runs both, 28 Dec).
        .where(and(eq(agents.hostAssetId, assetId), isNull(agents.retiredAt), ne(agents.kind, 'network')))
        .orderBy(descPg(agents.lastHeartbeat))
        .limit(1)
      if (!agent) {
        return c.json({ detail: 'No EagleEye agent is installed on this device, so it cannot build an SBOM. '
          + 'Install the agent on it (its first inventory links the agent to this asset).' }, 409)
      }
      if (agent.kind === 'mobile') {
        return c.json({ detail: 'The EagleEye app on a phone reports its inventory only; it does not build an SBOM.' }, 409)
      }
      const sbomRefusal = jobRefusal((await agentPolicy(db, agent.agentId))?.resolved.effective ?? {}, 'sbom')
      if (sbomRefusal) return c.json({ detail: `${sbomRefusal} Change it on the Agents page.` }, 409)

      // One SBOM at a time. Agents from 2.2.6 say which kind is running (network_info.sbom_mode).
      const [running] = await db.select({ scanId: scanResults.scanId, networkInfo: scanResults.networkInfo }).from(scanResults)
        .where(and(eq(scanResults.subnet, assetId), eq(scanResults.scanType, 'sbom'), eq(scanResults.status, 'running')))
        .limit(1)
      if (running) {
        const mode = (running.networkInfo as { sbom_mode?: string } | null)?.sbom_mode
        return c.json({
          detail: mode === 'quick'
            ? 'A daily SBOM of this device is running; it usually finishes within a few minutes. Try again then for a full SBOM.'
            : mode === 'full'
              ? 'A full SBOM of this device is already running; its result will appear here when it finishes.'
              : 'An SBOM scan of this device is already running',
        }, 409)
      }

      // Cancel any existing pending SBOM scans for this asset to avoid duplicates.
      await db.update(scanResults)
        .set({ status: 'cancelled' })
        .where(and(
          eq(scanResults.subnet, assetId),
          eq(scanResults.scanType, 'sbom'),
          eq(scanResults.status, 'pending'),
        ))

      // Pending SBOM job. subnet carries the assetId (the SBOM pages and the pending
      // poll read it); ingest checks it is the uploading agent's own host.
      const [scan] = await db.insert(scanResults).values({
        agentId:   agent.agentId,
        tenantId:  asset.tenantId,
        scanType:  'sbom',
        subnet:    assetId,
        status:    'pending',
        rawResults: [],
      }).returning({ scanId: scanResults.scanId })

      if (!scan) return c.json({ detail: 'Failed to create scan record' }, 500)

      return c.json({
        scan_id:  scan.scanId,
        status:   'pending',
        message:  agent.online
          ? 'SBOM scan queued. The agent on this device picks it up within 30 seconds.'
          : 'The agent on this device is offline. The scan runs if it reconnects within 90 minutes.',
      }, 202)
    } catch (err) {
      console.error('scan-sbom error:', err)
      return c.json({ detail: 'Failed to queue SBOM scan' }, 500)
    }
  }
)

export default app
