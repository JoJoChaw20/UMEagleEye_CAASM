// Coverage findings in SQL (lib/coverageFindings.ts has the definitions): the WHERE fragment of each asset
// finding (the Inventory's ?finding= filter), and the counts of all of them plus the networks not covered
// (GET /assets/findings: the dashboard card, the Inventory bar, the reports). The same fragment counts and
// lists, so a count equals the list it opens.
// Column names are written out ("assets"."asset_id"), as in services/sourceChecks.ts: in a one-table select
// Drizzle renders a column bare, which would bind to a sub-select's own table.
import { and, eq, gte, sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { isoShift, notInJson, rows } from '../db/d1Sql'
import { assets, scanResults } from '../db/schema.d1'
import {
  ACTIVE_NETWORK_DAYS, ASSET_FINDINGS, FULL_SCAN_DAYS, NOT_SEEN_DAYS, RECENT_DAYS, WAITING_DAYS,
  confirmedShare, networkGap, type AssetFinding, type NetworkGap,
} from '../lib/coverageFindings'
import { buildNetworks } from '../lib/discoveryNetworks'
import { coverageOf, countIn, withLeft } from '../lib/agentRouting'
import { inService } from '../lib/assetLifecycle'
import { COMPUTER_TYPES, REGISTER_KINDS } from '../lib/sourceChecks'
import { CUSTOM_REGISTER_SQL } from '../lib/integrations/registry'
import { sourceCheckSql } from './sourceChecks'
import { routeAgents } from './agentRouting'

// Postgres GREATEST skips a NULL; SQLite's scalar max() returns NULL when any argument is NULL, so each side falls back to the other
const LAST_SEEN = sql.raw(`max(coalesce("assets"."last_scanned", "assets"."inventory_collected_at"), coalesce("assets"."inventory_collected_at", "assets"."last_scanned"))`)
const MINE = sql.raw(`"assets"."in_my_assets"`)
const days = (n: number) => isoShift(`-${n} days`)   // the day counts are constants (lib/coverageFindings.ts)
const computers = sql.raw(COMPUTER_TYPES.map((t) => `'${t}'`).join(', '))   // constants only
const registers = sql.raw(REGISTER_KINDS.map((t) => `'${t}'`).join(', '))

/** The WHERE fragment of one asset finding (lib/coverageFindings.ts). */
export function findingSql(f: AssetFinding): SQL {
  switch (f) {
    case 'retired_active':
      return sourceCheckSql('retired_active')
    case 'not_seen':
      return sql`${MINE} AND "assets"."lifecycle" = 'in_use' AND COALESCE(${LAST_SEEN}, "assets"."created_at") < ${days(NOT_SEEN_DAYS)}`
    case 'no_agent':
      return sql`${MINE} AND ${inService()} AND "assets"."device_type" IN (${computers}) AND "assets"."endpoint_inventory" IS NULL`
    case 'not_in_register':
      return sql`${inService()} AND ${sourceCheckSql('not_in_register')}`
    case 'no_owner':
      return sql`${MINE} AND ${inService()} AND NULLIF(trim("assets"."owner"), '') IS NULL`
    case 'waiting':
      return sql`NOT ${MINE} AND ${inService()} AND "assets"."created_at" < ${days(WAITING_DAYS)} AND ${LAST_SEEN} >= ${days(RECENT_DAYS)}`
    case 'unidentified':
      return sql`${inService()} AND "assets"."device_type" = 'unknown' AND ${LAST_SEEN} >= ${days(RECENT_DAYS)}`
  }
}

export interface UncoveredNetwork { subnet: string; gap: NetworkGap; assets: number; last_full_scan_at: string | null }

export interface CoverageFindings {
  counts: Record<AssetFinding | 'network', number>
  networks: UncoveredNetwork[]
  /** My Assets in service seen by two or more sources (agent, scans, listening, network agent, connected
   *  tools, spreadsheets; a hand entry does not confirm), of all My Assets in service */
  confirmed: { count: number; total: number; percent: number | null }
  /** a register, MDM or spreadsheet is connected, so Not in any register is counted */
  register_connected: boolean
}

/** Every coverage finding of a tenant (all tenants for a superadmin without one: no networks then). */
export async function coverageFindings(db: DB, tenantId: string | undefined, now = new Date()): Promise<CoverageFindings> {
  const scope = tenantId ? eq(assets.tenantId, tenantId) : undefined
  const sources2 = sql`(SELECT count(DISTINCT s.source_kind) FROM asset_sources s
    WHERE s.asset_id = "assets"."asset_id" AND s.source_kind <> 'manual') >= 2`
  const [[row], networks] = await Promise.all([
    db.select({
      ...Object.fromEntries(ASSET_FINDINGS.map((f) => [f, sql<number>`count(*) filter (where ${findingSql(f)})`])) as Record<AssetFinding, SQL<number>>,
      mine: sql<number>`count(*) filter (where ${MINE} and ${inService()})`,
      confirmed: sql<number>`count(*) filter (where ${MINE} and ${inService()} and ${sources2})`,
      register: sql<boolean>`EXISTS (SELECT 1 FROM integrations i WHERE ${tenantId ? sql`i.tenant_id = ${tenantId} AND ` : sql``}i.enabled AND i.last_sync_ok
        AND (i.kind IN (${registers}) OR ${sql.raw(CUSTOM_REGISTER_SQL)}))`,
    }).from(assets).where(scope),
    tenantId ? uncoveredNetworks(db, tenantId, now) : Promise.resolve([]),
  ])
  const counts = Object.fromEntries(ASSET_FINDINGS.map((f) => [f, Number(row?.[f] ?? 0)])) as Record<AssetFinding, number>
  return {
    counts: { ...counts, network: networks.length },
    networks,
    confirmed: { count: row?.confirmed ?? 0, total: row?.mine ?? 0, percent: confirmedShare(row?.confirmed ?? 0, row?.mine ?? 0) },
    register_connected: !!row?.register,
  }
}

/** Networks of the last ACTIVE_NETWORK_DAYS with assets of yours and no agent there, or no full scan in
 *  FULL_SCAN_DAYS (Discovery's networks and coverage, routes/scans.ts GET /networks). */
async function uncoveredNetworks(db: DB, tenantId: string, now: Date): Promise<UncoveredNetwork[]> {
  const since = new Date(now.getTime() - FULL_SCAN_DAYS * 86400_000)
  const [records, routing, owned] = await Promise.all([
    db.select({
      scanId: scanResults.scanId, agentId: scanResults.agentId, scanType: scanResults.scanType,
      subnet: scanResults.subnet, status: scanResults.status, hostsDiscovered: scanResults.hostsDiscovered,
      networkInfo: scanResults.networkInfo, startedAt: scanResults.startedAt, completedAt: scanResults.completedAt,
    }).from(scanResults)
      .where(and(eq(scanResults.tenantId, tenantId), notInJson(scanResults.scanType, ['sbom', 'inventory']), gte(scanResults.startedAt, since)))
      .limit(5000),
    routeAgents(db, tenantId),
    // My Assets in service with an address, other than a computer an agent runs on (it is the sensor)
    rows<{ ip: string | null }>(db, sql`SELECT a.ip_address AS ip FROM assets a
      WHERE a.tenant_id = ${tenantId} AND a.in_my_assets AND a.ip_address IS NOT NULL
        AND a.lifecycle NOT IN ('retired', 'lost', 'disposed')
        AND NOT EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = a.asset_id AND g.retired_at IS NULL)`),
  ])
  const ips = owned.map((r) => r.ip).filter((ip): ip is string => !!ip)
  const activeSince = now.getTime() - ACTIVE_NETWORK_DAYS * 86400_000
  const out: UncoveredNetwork[] = []
  for (const n of buildNetworks(records, new Map(), [])) {
    if (n.crawl_only || Date.parse(n.latest_at) < activeSince) continue
    const mine = countIn(n.subnet, ips)
    const state = withLeft(coverageOf(n.subnet, routing), n.agent_ids, n.latest_at, routing)?.state ?? null
    const gap = networkGap({ state, ownAssets: mine, lastFullScanAt: n.last_full_scan?.at ?? null }, now)
    if (gap) out.push({ subnet: n.subnet, gap, assets: mine, last_full_scan_at: n.last_full_scan?.at ?? null })
  }
  return out.sort((a, b) => b.assets - a.assets)
}
