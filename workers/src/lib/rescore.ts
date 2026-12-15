/**
 * Criticality scoring entry point + bulk rescoring.
 *
 * Every writer scores with ACTIVE_MODEL = v3 (lib/criticalityV3.ts: roles from the agent,
 * personal data, the agent's ports when unscanned) through scoreAsset(), so ingest, inventory,
 * create/PATCH and rescore can never disagree. v2 (lib/criticalityV2.ts) is kept for the
 * read-only comparison (scripts/compare-scorers.ts); v1 is gone. Each asset records which model
 * produced its score (assets.criticality_model), so an older score is rewritten by the next
 * rescore. A level a person set (assets.criticality_override, migration 0059) is kept by a
 * database trigger whatever a writer sends, and the rescore leaves such assets alone.
 *
 * Bulk rescoring prefetches the tenant's assets in a constant number of queries,
 * recomputes every score IN MEMORY from each asset's own facts, and writes back only
 * the assets whose score, model or posture changed, via db.batch in ~100-statement
 * chunks. This keeps Cloudflare subrequests constant instead of one UPDATE per asset
 * (which blew the Free-plan 50/request limit). Posture is refreshed from the stored
 * inventory at the same time, so a posture rule change applies without new agent runs.
 */
import { eq, and } from 'drizzle-orm'
import { getDb } from '../db/client'
import { inJson } from '../db/d1Sql'
import { assets } from '../db/schema.d1'
import { computeCriticalityV2, type ScoringResultV2 } from './criticalityV2'
import { computeCriticalityV3, type ScoringResultV3 } from './criticalityV3'
import { isTrimmed } from './valueSize'
import { POSTURE_MODEL, evaluatePosture } from './endpointPosture'
import { applyHint, deviceTypeHint, type DeviceTypeHint } from './deviceHints'

type DbClient = ReturnType<typeof getDb>

export type CriticalityModel = 2 | 3
/** The formula the app scores with. */
export const ACTIVE_MODEL: CriticalityModel = 3

export interface RescoreChange {
  assetId: string
  score: number
  model: CriticalityModel
  /** Classifier v2: refreshed hint, and the type when a high-confidence hint filled an unknown one. */
  hint?: DeviceTypeHint | null
  deviceType?: string
  deviceTypeSource?: string
  baselineState?: unknown
  posture?: { postureScore: number | null; postureModel: number; postureChecks: unknown; postureAssessedAt: Date | null }
}
export interface RescorePlan { scanned: number; changes: RescoreChange[] }

export interface ScoreInput {
  deviceType: string
  isInternetFacing: boolean
  hostname: string | null | undefined
  osInfo: Record<string, unknown> | null | undefined
  owner: string | null | undefined
  // v2 inputs (ignored by v1)
  deviceTypeSource?: string | null
  internetFacingOverride?: boolean | null
  /** OS role the machine's agent reported (endpoint_inventory.os.role). */
  agentRole?: string | null
  /** Classifier v2 hint stored on the asset (assets.device_type_hint). */
  deviceTypeHint?: DeviceTypeHint | null
  // v3 inputs (ignored by v2)
  /** assets.personal_data, as a person marked it */
  personalData?: string | null
  /** assets.endpoint_inventory, or just its software_roles and network.listening (scoringInventory) */
  inventory?: unknown
  /** A role the AI named (Part 8, step 9) */
  inferredRole?: string | null
}

/** The part of a stored inventory the scorer reads: roles and listening programs (identity prefetch). */
export function scoringInventory(inventory: unknown): unknown {
  if (!inventory) return null
  const inv = inventory as { software_roles?: unknown; network?: { listening?: unknown } }
  return { software_roles: inv.software_roles ?? [], network: { listening: inv.network?.listening ?? [] } }
}

/**
 * Deep equality for JSON values, independent of key order. Postgres jsonb does not keep
 * the key order it was given, so comparing a freshly built object with a stored one via
 * JSON.stringify always differed (every rescore rewrote every hinted asset).
 */
export function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (a == null || b == null || typeof a !== 'object' || typeof b !== 'object') return a === b
  if (Array.isArray(a) !== Array.isArray(b)) return false
  if (Array.isArray(a)) {
    const bb = b as unknown[]
    return a.length === bb.length && a.every((v, i) => sameJson(v, bb[i]))
  }
  const ao = a as Record<string, unknown>, bo = b as Record<string, unknown>
  // An undefined property is not stored in jsonb, so it counts as absent.
  const ak = Object.keys(ao).filter(k => ao[k] !== undefined), bk = Object.keys(bo).filter(k => bo[k] !== undefined)
  return ak.length === bk.length && ak.every(k => Object.prototype.hasOwnProperty.call(bo, k) && sameJson(ao[k], bo[k]))
}

/** The OS role an agent reported, from a stored endpoint inventory. */
export function agentRoleOf(endpointInventory: unknown): string | null {
  const os = (endpointInventory as { os?: { role?: unknown } } | null)?.os
  return typeof os?.role === 'string' ? os.role : null
}

/** Full result (score, factors, breakdown) for the given model. */
export function scoreDetail(input: ScoreInput, model: CriticalityModel): ScoringResultV2 | ScoringResultV3 {
  const osInfo = (input.osInfo ?? {}) as Record<string, unknown>
  const common = {
    deviceType: input.deviceType, deviceTypeSource: input.deviceTypeSource,
    isInternetFacing: input.isInternetFacing, internetFacingOverride: input.internetFacingOverride,
    hostname: input.hostname, osInfo, agentRole: input.agentRole, deviceTypeHint: input.deviceTypeHint,
  }
  if (model === 2) return computeCriticalityV2(common)
  return computeCriticalityV3({ ...common, personalData: input.personalData, inventory: input.inventory, inferredRole: input.inferredRole })
}

/**
 * PURE single-asset scorer — the ONE entry point for criticality used by bulk
 * rescore, the per-asset rescore endpoint, PATCH recompute, POST create, scan ingest
 * and agent inventory. Derives the score from the asset's own facts only. It does NOT
 * take any topology input — criticality must never depend on the graph.
 */
export function scoreAsset(input: ScoreInput, model: CriticalityModel = ACTIVE_MODEL): number {
  return scoreDetail(input, model).score
}

/** Scoring inputs from a full assets row. */
export function scoreInputOf(row: Pick<typeof assets.$inferSelect,
  'deviceType' | 'deviceTypeSource' | 'isInternetFacing' | 'internetFacingOverride' | 'hostname' | 'osInfo' | 'owner' | 'endpointInventory'>
  & Partial<Pick<typeof assets.$inferSelect, 'deviceTypeHint' | 'personalData'>>): ScoreInput {
  return {
    deviceType: row.deviceType, deviceTypeSource: row.deviceTypeSource,
    isInternetFacing: row.isInternetFacing, internetFacingOverride: row.internetFacingOverride,
    hostname: row.hostname, osInfo: row.osInfo as Record<string, unknown> | null, owner: row.owner,
    agentRole: agentRoleOf(row.endpointInventory), deviceTypeHint: (row.deviceTypeHint as DeviceTypeHint | null) ?? null,
    personalData: row.personalData ?? null, inventory: row.endpointInventory,
  }
}

type RescoreRow = Pick<typeof assets.$inferSelect,
  'assetId' | 'deviceType' | 'isInternetFacing' | 'hostname' | 'osInfo' | 'criticalityScore' | 'owner'>
  & Partial<Pick<typeof assets.$inferSelect,
    'deviceTypeSource' | 'internetFacingOverride' | 'endpointInventory' | 'inventoryCollectedAt' | 'criticalityModel' | 'postureModel' | 'postureScore'
    | 'macAddress' | 'hardwareVendor' | 'deviceTypeHint' | 'baselineState' | 'personalData' | 'criticalityOverride'>>

/**
 * PURE: recompute scores in memory and return only the assets whose score or model
 * differs from the stored value, plus agent assets whose posture is missing or from
 * an older posture model, plus assets whose classifier v2 hint changed (a
 * high-confidence hint also fills an unknown type). No DB access — unit-testable
 * (see rescore-demo, device-hints-demo).
 */
export function planRescore(rows: RescoreRow[], model: CriticalityModel = ACTIVE_MODEL): RescorePlan {
  const changes: RescoreChange[] = []
  for (const asset of rows) {
    const osInfo = asset.osInfo as Record<string, unknown> | null
    const hint = deviceTypeHint({ hostname: asset.hostname, mac: asset.macAddress, vendor: asset.hardwareVendor, osInfo })
    const typed = applyHint({ deviceType: asset.deviceType, deviceTypeSource: asset.deviceTypeSource ?? null }, hint)
    // Rows read without the hint column (older callers) never count as a hint change.
    const hintChanged = 'deviceTypeHint' in asset && !sameJson(hint, asset.deviceTypeHint ?? null)
    const score = scoreAsset({
      deviceType: typed.deviceType,
      deviceTypeSource: typed.deviceTypeSource,
      isInternetFacing: asset.isInternetFacing,
      internetFacingOverride: asset.internetFacingOverride ?? null,
      hostname: asset.hostname,
      osInfo,
      owner: asset.owner,
      agentRole: agentRoleOf(asset.endpointInventory),
      deviceTypeHint: hint,
      personalData: asset.personalData ?? null,
      inventory: asset.endpointInventory,
    }, model)
    // A level a person set stays: neither the score nor its model is rewritten (the trigger would keep it anyway)
    const overridden = asset.criticalityOverride != null
    const storedModel = asset.criticalityModel ?? 2
    let posture: RescoreChange['posture']
    // a trimmed inventory (lists cut to fit) is never judged: the posture stored from the whole one stays
    if (asset.endpointInventory != null && !isTrimmed(asset.endpointInventory) && asset.postureModel !== POSTURE_MODEL) {
      const r = evaluatePosture(asset.endpointInventory)
      // Assessed = when the agent collected the facts, not when they were scored.
      posture = { postureScore: r.score, postureModel: r.model, postureChecks: r.checks, postureAssessedAt: asset.inventoryCollectedAt ?? null }
    }
    let typeChange: Pick<RescoreChange, 'deviceType' | 'deviceTypeSource' | 'baselineState'> = {}
    if (typed.changed) {
      typeChange = { deviceType: typed.deviceType, deviceTypeSource: typed.deviceTypeSource }
      // Filling an unknown type is classification, not drift: move an automatic baseline with it.
      const b = asset.baselineState as Record<string, unknown> | null | undefined
      if (b && b['auto_set'] === true && b['device_type'] === asset.deviceType) typeChange.baselineState = { ...b, device_type: typed.deviceType }
    }
    const scoreMoves = !overridden && (score !== asset.criticalityScore || storedModel !== model)
    if (scoreMoves || posture || hintChanged || typed.changed) {
      changes.push({
        assetId: asset.assetId, score: overridden ? asset.criticalityScore : score, model: overridden ? storedModel as CriticalityModel : model,
        ...(posture ? { posture } : {}),
        ...(hintChanged || typed.changed ? { hint } : {}), ...typeChange,
      })
    }
  }
  return { scanned: rows.length, changes }
}

/**
 * Rescore a set of assets (by ID) with the active model. If assetIds is empty,
 * rescores ALL assets for the tenant.
 *
 * Subrequests: 1 (assets) + ceil(changed / 100) batch writes — constant regardless
 * of asset count. (No topology read.)
 */
export async function rescoreAssets(
  db: DbClient,
  tenantId: string | null,
  assetIds?: string[],
  opts?: { myAssetsOnly?: boolean; discoveredOnly?: boolean },
): Promise<RescorePlan & { model: CriticalityModel; scoresChanged: number }> {
  const model = ACTIVE_MODEL
  // Fetch asset rows (1 query). scope=my_assets adds in_my_assets=true to the
  // tenant prefetch; scope=discovered adds in_my_assets=false.
  let rows: (typeof assets.$inferSelect)[]
  if (assetIds && assetIds.length > 0) {
    rows = await db.select().from(assets).where(inJson(assets.assetId, assetIds))
  } else if (tenantId) {
    const membership = opts?.myAssetsOnly ? eq(assets.inMyAssets, true)
      : opts?.discoveredOnly ? eq(assets.inMyAssets, false)
      : undefined
    rows = await db.select().from(assets).where(
      membership ? and(eq(assets.tenantId, tenantId), membership) : eq(assets.tenantId, tenantId),
    )
  } else {
    return { scanned: 0, changes: [], model, scoresChanged: 0 }
  }
  if (rows.length === 0) return { scanned: 0, changes: [], model, scoresChanged: 0 }

  const plan = planRescore(rows, model)
  // A change may only refresh posture, a suggestion or the formula tag; count the
  // assets whose criticality score itself moved.
  const previous = new Map(rows.map(r => [r.assetId, r.criticalityScore]))
  const scoresChanged = plan.changes.filter(ch => previous.get(ch.assetId) !== ch.score).length

  // Write only changed assets, in ~100-statement batches (one batch = one subrequest).
  const now = new Date()
  for (let i = 0; i < plan.changes.length; i += 100) {
    const slice = plan.changes.slice(i, i + 100)
    if (slice.length === 0) continue
    const stmts = slice.map(ch => db.update(assets).set({
      criticalityScore: ch.score, criticalityModel: ch.model, updatedAt: now,
      ...(ch.posture ?? {}),
      ...('hint' in ch ? { deviceTypeHint: ch.hint ?? null } : {}),
      ...(ch.deviceType ? { deviceType: ch.deviceType as typeof assets.$inferInsert['deviceType'], deviceTypeSource: ch.deviceTypeSource } : {}),
      ...(ch.baselineState ? { baselineState: ch.baselineState } : {}),
    }).where(eq(assets.assetId, ch.assetId)))
    await db.batch(stmts as [unknown, ...unknown[]] as Parameters<typeof db.batch>[0])
  }

  return { ...plan, model, scoresChanged }
}
