// The database side of scan routing and network coverage (lib/agentRouting.ts): a
// tenant's agents as the routing rules see them.

import { and, eq, isNull, sql } from 'drizzle-orm'
import type { getDb } from '../db/client'
import { agents, assets, discoverySensors, scanResults } from '../db/schema.d1'
import { inJson } from '../db/d1Sql'
import { inService } from '../lib/assetLifecycle'
import { discoveryRole } from '../lib/discoverySensor'
import type { RouteAgent } from '../lib/agentRouting'
import { policyOf, reportedOf, tenantPolicies } from './agentPolicy'
import { agentLiveness } from '../lib/agentLiveness'

type Db = ReturnType<typeof getDb>
const ONLINE_MS = 2 * 60_000

/** The networks an agent reported it is directly on (2.5.1+). */
function reportedNetworkList(a: Parameters<typeof reportedOf>[0]): string[] {
  const n = (reportedOf(a) as { networks?: unknown }).networks
  return Array.isArray(n) ? n.filter((x): x is string => typeof x === 'string') : []
}

// A network agent is left out: it runs no scans (it refuses them) and listens to no network,
// so it neither takes a scan nor covers a network here (Discovery shows its crawls apart).
// opts.ignoreDiscovery: without the discovery roles (choosing the sensors themselves needs no more).
export async function routeAgents(db: Db, tenantId: string, opts: { ignoreDiscovery?: boolean } = {}): Promise<RouteAgent[]> {
  const rows = await db.select().from(agents).where(and(eq(agents.tenantId, tenantId), isNull(agents.retiredAt),
    sql`${agents.kind} IS NOT 'network'`))
  if (!rows.length) return []
  const tenant = (await tenantPolicies(db, [tenantId])).get(tenantId) ?? null
  // Each network's discovery sensor (services/discoverySensor.ts): scans go to it first, and its role
  // decides whether it listens
  const sensors = opts.ignoreDiscovery ? [] : await db.select({ network: discoverySensors.network, agentId: discoverySensors.agentId })
    .from(discoverySensors).where(eq(discoverySensors.tenantId, tenantId))
  const queued = await db.select({ agentId: scanResults.agentId })
    .from(scanResults)
    .where(and(
      inJson(scanResults.agentId, rows.map((r) => r.agentId)),
      eq(scanResults.scanType, 'active'),
      inJson(scanResults.status, ['pending', 'running']),
    ))
    .groupBy(scanResults.agentId)
  const busy = new Set(queued.map((q) => q.agentId))
  const now = Date.now()
  return rows.map((a) => {
    const role = opts.ignoreDiscovery ? null : discoveryRole({ agent_id: a.agentId, local_ip: a.gatewayIp,
      networks: reportedNetworkList(a) }, sensors.map((s) => ({ network: s.network, agent_id: s.agentId })))
    const effective = policyOf(a, tenant, role).effective
    return {
      agent_id: a.agentId,
      name: a.name,
      online: !!a.lastHeartbeat && now - new Date(a.lastHeartbeat).getTime() < ONLINE_MS,
      liveness: agentLiveness(a.lastHeartbeat, a.kind, now),
      scanner: typeof effective.scanner === 'boolean' ? effective.scanner : null,
      passive: typeof effective.passive === 'boolean' ? effective.passive : null,
      networks: reportedNetworkList(a),
      local_ip: a.gatewayIp,                 // the column has always held the agent's own address
      busy: busy.has(a.agentId),
      last_heartbeat: a.lastHeartbeat ? new Date(a.lastHeartbeat).toISOString() : null,
      sensor_for: sensors.filter((s) => s.agentId === a.agentId).map((s) => s.network),
    }
  })
}

/** PCs and servers in this tenant with no agent of their own (their addresses). */
export async function unmanagedHostIps(db: Db, tenantId: string): Promise<string[]> {
  // in service = not retired, lost or disposed, and not archived (lib/assetLifecycle.ts inService)
  const rows = await db.select({ ip: assets.ipAddress }).from(assets).where(and(
    eq(assets.tenantId, tenantId), inJson(assets.deviceType, ['server', 'workstation']), isNull(assets.inventoryCollectedAt), inService(),
    sql`NOT EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = ${assets.assetId} AND g.retired_at IS NULL)`))
  return rows.map((r) => r.ip).filter((ip): ip is string => !!ip)
}
