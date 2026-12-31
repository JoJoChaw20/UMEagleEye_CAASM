// Discovery sensors, the database side (rules in lib/discoverySensor.ts): who is each network's sensor
// (discovery_sensors), the role that gives each agent's policy, a person's choice, and the weekly full
// scan of each network by its sensor (decision D8).
import { and, eq, gte, isNull, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { inJson, jsonChunks, jx, rawStatement } from '../db/d1Sql'
import type { Env } from '../types'
import { agents, assets, discoverySensors, scanResults, tenants } from '../db/schema.d1'
import { chooseSensors, discoveryRole, type SensorCandidate, type SensorChoice } from '../lib/discoverySensor'
import { parseCidr } from '../lib/agentRouting'
import { routeAgents } from './agentRouting'
import { invalidateAgentHub } from './agentHub'

/** A full scan of a network is due after this long (the RMiT measure needs one every 90 days). */
export const WEEKLY_SCAN_DAYS = 7
/** The agent's own engine scans at most 4096 addresses: larger networks are listened to, not scanned weekly. */
export const MAX_WEEKLY_PREFIX = 20

/** Every sensor of a tenant (one query). */
export async function sensorsOf(db: DB, tenantId: string): Promise<SensorChoice[]> {
  const rows = await db.select({ network: discoverySensors.network, agentId: discoverySensors.agentId, manual: discoverySensors.manualAgentId })
    .from(discoverySensors).where(eq(discoverySensors.tenantId, tenantId))
  return rows.map((r) => ({ network: r.network, agent_id: r.agentId, manual_agent_id: r.manual }))
}

/** The discovery role of each agent of these tenants, for its policy (one query per call). */
export async function discoveryRoles(db: DB, agentRows: { agentId: string; tenantId: string | null; reported: unknown; gatewayIp: string | null }[]): Promise<Map<string, 'sensor' | 'other' | null>> {
  const out = new Map<string, 'sensor' | 'other' | null>()
  const tenantIds = [...new Set(agentRows.map((a) => a.tenantId).filter((t): t is string => !!t))]
  if (!tenantIds.length) return out
  const rows = await db.select({ tenantId: discoverySensors.tenantId, network: discoverySensors.network, agentId: discoverySensors.agentId })
    .from(discoverySensors).where(inJson(discoverySensors.tenantId, tenantIds))
  for (const a of agentRows) {
    const sensors = rows.filter((r) => r.tenantId === a.tenantId).map((r) => ({ network: r.network, agent_id: r.agentId }))
    out.set(a.agentId, discoveryRole({ agent_id: a.agentId, networks: reportedNetworks(a.reported), local_ip: a.gatewayIp }, sensors))
  }
  return out
}

/** The networks each of these agents is the discovery sensor of (one query). */
export async function sensorNetworksOf(db: DB, agentIds: string[]): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>()
  if (!agentIds.length) return out
  const rows = await db.select({ agentId: discoverySensors.agentId, network: discoverySensors.network })
    .from(discoverySensors).where(inJson(discoverySensors.agentId, agentIds))
  for (const r of rows) out.set(r.agentId, [...(out.get(r.agentId) ?? []), r.network].sort())
  return out
}

const reportedNetworks = (reported: unknown): string[] => {
  const n = (reported as { networks?: unknown } | null)?.networks
  return Array.isArray(n) ? n.filter((x): x is string => typeof x === 'string') : []
}

/**
 * Choose the sensors of a tenant again (nightly, when an agent reports other networks, when a person
 * changes one, when the tenant switches discovery on or off) and store them. Agents whose role changed
 * are told through the agent hub. Returns whether anything changed.
 */
export async function refreshSensors(db: DB, env: Env | null, tenantId: string): Promise<boolean> {
  const [tenant] = await db.select({ on: tenants.discoverySensor }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
  const stored = await sensorsOf(db, tenantId)
  let next: SensorChoice[] = []
  if (tenant?.on) {
    const [routing, facts] = await Promise.all([
      routeAgents(db, tenantId, { ignoreDiscovery: true }),
      db.select({ agentId: agents.agentId, formFactor: sql<string | null>`${assets.endpointInventory}->'hardware'->>'form_factor'`,
        osRole: sql<string | null>`${assets.endpointInventory}->'os'->>'role'` })
        .from(agents).leftJoin(assets, eq(assets.assetId, agents.hostAssetId))
        .where(and(eq(agents.tenantId, tenantId), isNull(agents.retiredAt), eq(agents.kind, 'host'))),
    ])
    const byId = new Map(facts.map((f) => [f.agentId, f]))
    const candidates: SensorCandidate[] = routing.filter((r) => byId.has(r.agent_id))
      .map((r) => ({ ...r, formFactor: byId.get(r.agent_id)?.formFactor ?? null, osRole: byId.get(r.agent_id)?.osRole ?? null }))
    next = chooseSensors(candidates, stored)
  }
  const key = (s: SensorChoice) => `${s.network}|${s.agent_id}|${s.manual_agent_id ?? ''}`
  const changed = stored.length !== next.length || next.some((n) => !stored.some((s) => key(s) === key(n)))
  if (!changed) return false
  const gone = stored.filter((s) => !next.some((n) => n.network === s.network)).map((s) => s.network)
  const now = new Date()
  await db.batch([
    ...(gone.length ? [db.delete(discoverySensors).where(and(eq(discoverySensors.tenantId, tenantId), inJson(discoverySensors.network, gone)))] : []),
    ...next.map((n) => db.insert(discoverySensors).values({ tenantId, network: n.network, agentId: n.agent_id, manualAgentId: n.manual_agent_id, updatedAt: now })
      .onConflictDoUpdate({ target: [discoverySensors.tenantId, discoverySensors.network],
        set: { agentId: n.agent_id, manualAgentId: n.manual_agent_id, updatedAt: now } })),
  ] as unknown as Parameters<typeof db.batch>[0])
  if (env) await invalidateAgentHub(env, { tenantId }).catch((err) => console.error('discovery: agent hub refresh failed:', err))
  return true
}

/** A person chooses a network's sensor (agentId), or gives it back to the automatic choice (null). */
export async function chooseSensor(db: DB, env: Env | null, tenantId: string, network: string, agentId: string | null, userId: string): Promise<void> {
  const [row] = await db.select().from(discoverySensors)
    .where(and(eq(discoverySensors.tenantId, tenantId), eq(discoverySensors.network, network))).limit(1)
  if (!row) throw new Error('This network has no discovery sensor')
  await db.update(discoverySensors).set({ manualAgentId: agentId, agentId: agentId ?? row.agentId, chosenBy: userId, updatedAt: new Date() })
    .where(and(eq(discoverySensors.tenantId, tenantId), eq(discoverySensors.network, network)))
  await refreshSensors(db, env, tenantId)
  if (env) await invalidateAgentHub(env, { tenantId }).catch(() => {})
}

/**
 * The weekly full scan (D8): each network whose sensor is known gets a network scan when it has had no
 * completed one for WEEKLY_SCAN_DAYS and none is waiting. Networks larger than a /MAX_WEEKLY_PREFIX are
 * left to listening. Returns how many were queued.
 */
export async function queueWeeklyScans(db: DB, env: Env | null): Promise<number> {
  const due = await db.select({ tenantId: discoverySensors.tenantId, network: discoverySensors.network, agentId: discoverySensors.agentId })
    .from(discoverySensors).innerJoin(tenants, eq(tenants.tenantId, discoverySensors.tenantId))
    .where(and(eq(tenants.weeklyNetworkScan, true), eq(tenants.discoverySensor, true), eq(tenants.isActive, true)))   // not a suspended tenant
  const scannable = due.filter((d) => (parseCidr(d.network)?.prefix ?? 0) >= MAX_WEEKLY_PREFIX)
  if (!scannable.length) return 0
  const since = new Date(Date.now() - WEEKLY_SCAN_DAYS * 86400_000)
  const recent = await db.select({ tenantId: scanResults.tenantId, subnet: scanResults.subnet }).from(scanResults)
    .where(and(eq(scanResults.scanType, 'active'), inJson(scanResults.subnet, scannable.map((d) => d.network)),
      sql`(${scanResults.status} IN ('pending', 'running') OR (${scanResults.status} = 'completed' AND ${gte(scanResults.completedAt, since)}))`))
  const done = new Set(recent.map((r) => `${r.tenantId}|${r.subnet}`))
  const queue = scannable.filter((d) => !done.has(`${d.tenantId}|${d.network}`))
  if (!queue.length) return 0
  // one INSERT ... SELECT per 500 networks (every statement of a batch counts toward D1's 1000 queries an invocation)
  await db.batch(jsonChunks(queue).map((chunk) => rawStatement(db, sql`
    INSERT INTO scan_results (agent_id, tenant_id, scan_type, subnet, status, hosts_discovered, raw_results, network_info)
    SELECT ${jx('agentId')}, ${jx('tenantId')}, 'active', ${jx('network')}, 'pending', 0, '[]', '{"trigger":"weekly"}'
    FROM json_each(${chunk}) j`)) as unknown as Parameters<typeof db.batch>[0])
  if (env) await invalidateAgentHub(env, { agentIds: [...new Set(queue.map((d) => d.agentId))] }).catch(() => {})
  return queue.length
}
