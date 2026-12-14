// Agent routing and policy (services/agentRouting.ts, services/agentPolicy.ts) on D1. Expected values come from the
// Postgres SQL of fbbbea5 (IS DISTINCT FROM, the GREATEST/-infinity archive test, uuid-typed lists).
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { agents, scanResults, tenants } from '../db/schema.d1'
import { routeAgents, unmanagedHostIps } from './agentRouting'
import { agentPolicy, tenantPolicies } from './agentPolicy'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const ago = (ms: number) => new Date(Date.now() - ms)

test('agent routing picks the online agent for a subnet like Neon', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const other = await seedTenant(t.db)
    const mk = (over: Partial<typeof agents.$inferInsert>) =>
      t.db.insert(agents).values({ tenantId, name: 'a', apiKeyHash: 'k', ...over }).returning().then((r) => r[0]!)
    const online = await mk({ name: 'online-pc', lastHeartbeat: ago(30_000), gatewayIp: '10.0.0.5',
      reported: { networks: ['10.0.0.0/24', 7, 'x'], settings: {}, capabilities: {}, policy_version: 'v' } })
    const stale = await mk({ name: 'stale-pc', lastHeartbeat: ago(60 * 60_000), gatewayIp: '10.0.1.5' })
    const never = await mk({ name: 'never-pc', lastHeartbeat: null })
    await mk({ name: 'network-agent', kind: 'network', lastHeartbeat: ago(1000) })      // left out: runs no scans
    await mk({ name: 'retired-pc', retiredAt: new Date(), lastHeartbeat: ago(1000) })    // left out
    await t.db.insert(agents).values({ tenantId: other, name: 'foreign', apiKeyHash: 'k', lastHeartbeat: ago(1000) })
    // the online agent has a scan waiting; the stale one has a finished scan only
    await t.db.insert(scanResults).values([
      { agentId: online.agentId, tenantId, scanType: 'active', status: 'running' },
      { agentId: stale.agentId, tenantId, scanType: 'active', status: 'completed' },
      { agentId: never.agentId, tenantId, scanType: 'inventory', status: 'pending' },
    ])
    const routed = await routeAgents(t.db, tenantId, { ignoreDiscovery: true })
    assert.deepEqual(routed.map((r) => r.name).sort(), ['never-pc', 'online-pc', 'stale-pc'])
    const by = Object.fromEntries(routed.map((r) => [r.name, r]))
    assert.equal(by['online-pc']!.online, true)
    assert.equal(by['online-pc']!.liveness, 'online')
    assert.equal(by['online-pc']!.busy, true)
    assert.deepEqual(by['online-pc']!.networks, ['10.0.0.0/24', 'x'])
    assert.equal(by['online-pc']!.local_ip, '10.0.0.5')
    assert.match(by['online-pc']!.last_heartbeat!, ISO)
    assert.equal(by['stale-pc']!.online, false)
    assert.equal(by['stale-pc']!.busy, false)
    assert.equal(by['stale-pc']!.liveness, 'offline')
    assert.equal(by['never-pc']!.last_heartbeat, null)
    assert.equal(by['never-pc']!.busy, false, 'an inventory job is not a queued scan')
    for (const r of routed) { assert.equal(typeof r.online, 'boolean'); assert.equal(typeof r.busy, 'boolean') }
    assert.deepEqual(routed.find((r) => r.name === 'online-pc')!.sensor_for, [])
    // with discovery roles read too (no sensors chosen): the same agents
    assert.equal((await routeAgents(t.db, tenantId)).length, 3)
    assert.deepEqual(await routeAgents(t.db, await seedTenant(t.db)), [])
  } finally { t.close() }
})

test('routeAgents with 150 agents queues them all (a list over 100 values)', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    t.raw.prepare(`INSERT INTO agents (tenant_id, name, api_key_hash)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 150) SELECT ?, 'a' || i, 'k' FROM n`).run(tenantId)
    const ids = (t.raw.prepare('SELECT agent_id AS id FROM agents').all() as { id: string }[]).map((r) => r.id)
    await t.db.insert(scanResults).values([{ agentId: ids[149]!, tenantId, scanType: 'active', status: 'pending' }])
    const routed = await routeAgents(t.db, tenantId, { ignoreDiscovery: true })
    assert.equal(routed.length, 150)
    assert.deepEqual(routed.filter((r) => r.busy).map((r) => r.agent_id), [ids[149]])
  } finally { t.close() }
})

test('unmanagedHostIps lists servers and workstations with no agent, not archived, in service', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const other = await seedTenant(t.db)
    const old = ago(30 * 86_400_000)
    const archivedAt = ago(5 * 86_400_000)
    const free = await seedAsset(t.db, { tenantId, ipAddress: '10.0.0.1', deviceType: 'server', hostname: 'free' })
    await seedAsset(t.db, { tenantId, ipAddress: '10.0.0.2', deviceType: 'workstation' })
    const withAgent = await seedAsset(t.db, { tenantId, ipAddress: '10.0.0.3', deviceType: 'server' })
    await seedAsset(t.db, { tenantId, ipAddress: '10.0.0.4', deviceType: 'network' })                       // not a PC
    await seedAsset(t.db, { tenantId, ipAddress: '10.0.0.5', deviceType: 'server', lifecycle: 'retired' })
    await seedAsset(t.db, { tenantId, ipAddress: '10.0.0.6', deviceType: 'server', inventoryCollectedAt: new Date() }) // has an inventory
    await seedAsset(t.db, { tenantId, ipAddress: '10.0.0.7', deviceType: 'server', archivedAt, lastScanned: old })     // archived, not seen since
    await seedAsset(t.db, { tenantId, ipAddress: '10.0.0.8', deviceType: 'server', archivedAt, lastScanned: new Date() }) // came back
    await seedAsset(t.db, { tenantId, ipAddress: '10.0.0.9', deviceType: 'server', archivedAt })                      // archived, never seen
    await seedAsset(t.db, { tenantId: other, ipAddress: '10.9.9.9', deviceType: 'server' })
    await t.db.insert(agents).values({ tenantId, name: 'g', apiKeyHash: 'k', hostAssetId: withAgent })
    const retired = await seedAsset(t.db, { tenantId, ipAddress: '10.0.0.10', deviceType: 'server' })
    await t.db.insert(agents).values({ tenantId, name: 'r', apiKeyHash: 'k', hostAssetId: retired, retiredAt: new Date() })
    assert.ok(free)
    const ips = await unmanagedHostIps(t.db, tenantId)
    assert.deepEqual([...ips].sort(), ['10.0.0.1', '10.0.0.10', '10.0.0.2', '10.0.0.8'])
  } finally { t.close() }
})

test('tenantPolicies and agentPolicy read the tenant defaults and resolve the policy', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db, { allowLocalScans: true })
    const none = await seedTenant(t.db)
    await t.db.update(tenants).set({ agentPolicy: { host: { scan_interval: 600 } }, discoverySensor: true }).where(
      (await import('drizzle-orm')).eq(tenants.tenantId, tenantId))
    const ids = Array.from({ length: 150 }, (_, i) => i < 148 ? `00000000-0000-4000-8000-${String(i).padStart(12, '0')}` : null)
    const map = await tenantPolicies(t.db, [tenantId, none, null, tenantId, ...ids])
    assert.deepEqual([...map.keys()].sort(), [tenantId, none].sort())
    const p = map.get(tenantId)!
    assert.equal(typeof p.allowLocalScans, 'boolean')
    assert.equal(p.allowLocalScans, true)
    assert.equal(typeof p.discoverySensor, 'boolean')
    assert.equal(p.discoverySensor, true)
    assert.deepEqual(p.agentPolicy, { host: { scan_interval: 600 } })
    assert.equal(map.get(none)!.allowLocalScans, false)
    assert.equal((await tenantPolicies(t.db, [])).size, 0)

    const [a] = await t.db.insert(agents).values({ tenantId, name: 'x', apiKeyHash: 'k' }).returning()
    const found = await agentPolicy(t.db, a!.agentId)
    assert.equal(found!.agent.agentId, a!.agentId)
    assert.ok(found!.resolved.version)
    assert.equal(await agentPolicy(t.db, '00000000-0000-4000-8000-000000000000'), null)
  } finally { t.close() }
})
