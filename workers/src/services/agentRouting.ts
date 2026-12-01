// The database side of scan routing and network coverage (lib/agentRouting.ts): a
// tenant's agents as the routing rules see them.

import { and, eq, inArray, isNull, sql } from 'drizzle-orm'
import type { getDb } from '../db/client'
import { agents, discoverySensors, scanResults } from '../db/schema'
import { discoveryRole } from '../lib/discoverySensor'
import type { RouteAgent } from '../lib/agentRouting'
import { policyOf, reportedOf, tenantPolicies } from './agentPolicy'
import { agentLiveness } from '../lib/agentLiveness'

type Db = ReturnType<typeof getDb>
const ONLINE_MS = 2 * 60_000

/** The networks an agent reported it is directly on (2.5.1+; network agents since 8b). */
function reportedNetworkList(a: Parameters<typeof reportedOf>[0]): string[] {
  const n = (reportedOf(a) as { networks?: unknown }).networks
  return Array.isArray(n) ? n.filter((x): x is string => typeof x === 'string') : []
}

// A network agent takes part since 8b: it runs the scans it is sent and listens on its own segment.
// One that reports no networks (a build before 8b) covers none and is chosen for none.
// opts.ignoreDiscovery: without the discovery roles (choosing the sensors themselves needs no more).
export async function routeAgents(db: Db, tenantId: string, opts: { ignoreDiscovery?: boolean } = {}): Promise<RouteAgent[]> {
  const all = await db.select().from(agents).where(and(eq(agents.tenantId, tenantId), isNull(agents.retiredAt)))
  // not even a network guessed from its address (lib/agentRouting.ts agentNetworks): it would refuse the scan
  const rows = all.filter((a) => a.kind !== 'network' || reportedNetworkList(a).length > 0)
  if (!rows.length) return []
  const tenant = (await tenantPolicies(db, [tenantId])).get(tenantId) ?? null
  // Each network's discovery sensor (services/discoverySensor.ts): scans go to it first, and its role
  // decides whether it listens
  const sensors = opts.ignoreDiscovery ? [] : await db.select({ network: discoverySensors.network, agentId: discoverySensors.agentId })
    .from(discoverySensors).where(eq(discoverySensors.tenantId, tenantId))
  const queued = await db.select({ agentId: scanResults.agentId })
    .from(scanResults)
    .where(and(
      inArray(scanResults.agentId, rows.map((r) => r.agentId)),
      eq(scanResults.scanType, 'active'),
      inArray(scanResults.status, ['pending', 'running']),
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
      kind: a.kind,
    }
  })
}

/** PCs and servers in this tenant with no agent of their own (their addresses). */
export async function unmanagedHostIps(db: Db, tenantId: string): Promise<string[]> {
  const rows = await db.execute(sql`
    SELECT a.ip_address AS ip FROM assets a
    WHERE a.tenant_id = ${tenantId} AND a.device_type IN ('server', 'workstation')
      AND a.inventory_collected_at IS NULL
      AND a.lifecycle NOT IN ('retired', 'lost', 'disposed')
      -- not archived (lib/assetLifecycle.ts archivedSql)
      AND NOT (a.archived_at IS NOT NULL AND COALESCE(GREATEST(a.last_scanned, a.inventory_collected_at), '-infinity'::timestamptz) <= a.archived_at)
      AND NOT EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = a.asset_id AND g.retired_at IS NULL)`)
  return (rows.rows as { ip: string | null }[]).map((r) => r.ip).filter((ip): ip is string => !!ip)
}
