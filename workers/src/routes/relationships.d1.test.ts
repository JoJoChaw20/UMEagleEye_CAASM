// Relationships on D1 (routes/relationships.ts, services/relationshipRefresh.ts): the subgraph, blast radius,
// the rebuild from the topology, manual edges. Expected values come from the Postgres SQL of 53e9740.
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { assetRelationships, assets, networkLinks, topologyNodes } from '../db/schema.d1'
import { classifyRelType, inferRelationshipsForTenant, loadBlastGraph } from './relationships'
import { refreshRelationships, refreshRelationshipsLater } from '../services/relationshipRefresh'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as any
const ago = (days: number) => new Date(Date.now() - 86_400_000 * days)

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const otherTenant = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const call = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/relationships${path}`, { headers, body })
  return { t, env, tenantId, otherTenant, userId, headers, call }
}
const rel = (s: string, d: string, type: 'connects_to' | 'depends_on' = 'connects_to') => ({ sourceAssetId: s, targetAssetId: d, relationshipType: type })

test('classifyRelType: infrastructure parents connect, hosts depend', () => {
  assert.equal(classifyRelType('switch', 'host'), 'connects_to')
  assert.equal(classifyRelType('gateway', 'switch'), 'connects_to')
  assert.equal(classifyRelType('host', 'host'), 'depends_on')
})

test('GET /graph/:assetId returns the subgraph, with 120 neighbours, and hides other tenants', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const hub = await seedAsset(d, { tenantId: w.tenantId, hostname: 'hub', ipAddress: '10.0.0.1', deviceType: 'network', criticalityScore: 7, isInternetFacing: true })
    const foreign = await seedAsset(d, { tenantId: w.otherTenant, hostname: 'foreign' })
    const ids: string[] = []
    for (let i = 0; i < 120; i++) ids.push(await seedAsset(d, { tenantId: w.tenantId, hostname: `n${i}`, ipAddress: `10.0.1.${i}` }))
    for (let i = 0; i < ids.length; i += 30) await d.insert(assetRelationships).values(ids.slice(i, i + 30).map((id) => rel(hub, id)))
    const res = await w.call('GET', `/graph/${hub}`)
    assert.equal(res.status, 200)
    const body = await json(res)
    assert.equal(body.nodes.length, 121)
    assert.equal(body.edges.length, 120)
    const hubNode = body.nodes.find((n: any) => n.asset_id === hub)
    assert.deepEqual([hubNode.edge_count, hubNode.criticality_score, hubNode.is_internet_facing, hubNode.layer], [120, 7, true, null])
    assert.equal(typeof hubNode.criticality_score, 'number')
    assert.equal(typeof hubNode.is_internet_facing, 'boolean')
    assert.deepEqual(body.edges[0], { source: hub, target: body.edges[0].target, relationship_type: 'connects_to' })
    assert.equal((await w.call('GET', `/graph/${foreign}`)).status, 404)
    assert.equal((await w.call('GET', `/graph/${crypto.randomUUID()}`)).status, 404)
  } finally { w.t.close() }
})

test('blast radius walks the tenant edges; the loader reads two queries', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const mk = (hostname: string, over = {}) => seedAsset(d, { tenantId: w.tenantId, hostname, ipAddress: `10.1.0.${hostname.length}${hostname.charCodeAt(0) % 9}`, criticalityScore: 5, ...over })
    const gw = await mk('gw', { deviceType: 'network' })
    const sw = await mk('sw1', { deviceType: 'network' })
    const host = await mk('host-a', { deviceType: 'server', criticalityScore: 9 })
    await d.insert(assetRelationships).values([rel(gw, sw), rel(sw, host)])
    const res = await w.call('GET', `/blast-radius/${gw}?max_depth=3`)
    assert.equal(res.status, 200)
    const body = await json(res)
    assert.equal(body.origin_asset_id, gw)
    assert.equal(body.total_affected, 2)
    assert.equal(body.max_depth, 2)
    assert.deepEqual(body.affected_assets.map((a: any) => [a.hostname, a.depth, a.criticality_score]), [['sw1', 1, 5], ['host-a', 2, 9]])
    assert.equal(body.truncated, false)
    assert.equal((await w.call('GET', `/blast-radius/${crypto.randomUUID()}`)).status, 404)
    t_stats: {
      w.t.stats.statements = 0
      const g = await loadBlastGraph(d, { startId: gw, tenantScopeId: w.tenantId })
      assert.equal(w.t.stats.statements, 2)
      assert.deepEqual([g.nodes.length, g.edges.length, g.truncated, g.startTenantId], [3, 2, false, w.tenantId])
    }
  } finally { w.t.close() }
})

test('relationships are rebuilt from the topology: old ones go, the tree becomes edges', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const gw = await seedAsset(d, { tenantId: w.tenantId, hostname: 'gateway', ipAddress: '10.2.0.1', deviceType: 'network', isInternetFacing: true })
    const hosts: string[] = []
    for (let i = 0; i < 5; i++) hosts.push(await seedAsset(d, { tenantId: w.tenantId, hostname: `h${i}`, ipAddress: `10.2.0.${10 + i}`, deviceType: 'server' }))
    const foreignA = await seedAsset(d, { tenantId: w.otherTenant, hostname: 'fa' })
    const foreignB = await seedAsset(d, { tenantId: w.otherTenant, hostname: 'fb' })
    await d.insert(assetRelationships).values([rel(hosts[0]!, hosts[1]!, 'depends_on'), rel(foreignA, foreignB)])   // a stale edge of this tenant, and another tenant's edge

    // POST /infer: the topology is built, then the edges (services/relationshipRefresh.ts)
    const res = await w.call('POST', '/infer')
    assert.equal(res.status, 200)
    const body = await json(res)
    assert.equal(body.relationships_created, 5)
    assert.equal(body.already_running, 0)
    assert.match(body.message, /Worked out 5 relationships across 1 tenant/)
    const edges = await d.select().from(assetRelationships)
    assert.equal(edges.filter((e) => e.sourceAssetId === gw && e.relationshipType === 'connects_to').length, 5)
    assert.equal(edges.some((e) => e.sourceAssetId === hosts[0]), false, 'the stale edge is gone')
    assert.equal(edges.some((e) => e.sourceAssetId === foreignA), true, "another tenant's edge stays")
    const mine = edges.find((e) => e.sourceAssetId === gw)!
    assert.equal(mine.confidence, '1.00')
    assert.match(mine.createdAt.toISOString(), ISO)
    assert.equal((await d.select().from(topologyNodes).where(eq(topologyNodes.tenantId, w.tenantId))).length, 6)
    assert.equal(await w.env.KV_CACHE.get(`relationships:rebuilding:${w.tenantId}`), null, 'the lock is released')

    // a rebuild already running: the call says so and asks for one more round
    await w.env.KV_CACHE.put(`relationships:rebuilding:${w.tenantId}`, '1')
    const busy = await json(await w.call('POST', '/infer'))
    assert.deepEqual([busy.relationships_created, busy.already_running], [0, 1])
    assert.match(busy.message, /already running/)
    assert.equal(await w.env.KV_CACHE.get(`relationships:again:${w.tenantId}`), '1')
    assert.equal(await refreshRelationships(w.env, w.tenantId), null)
    await w.env.KV_CACHE.delete(`relationships:rebuilding:${w.tenantId}`)

    // the "later" form runs even without an execution context (a test)
    refreshRelationshipsLater({ env: w.env, executionCtx: { waitUntil: () => { throw new Error('no context') } } }, w.tenantId)
    refreshRelationshipsLater({ env: w.env, executionCtx: { waitUntil: () => {} } }, null)
    for (let i = 0; i < 50 && (await w.env.KV_CACHE.get(`relationships:rebuilding:${w.tenantId}`)) !== null; i++) await new Promise((r) => setTimeout(r, 10))
    for (let i = 0; i < 50 && (await d.select().from(assetRelationships).where(eq(assetRelationships.sourceAssetId, gw))).length !== 5; i++) await new Promise((r) => setTimeout(r, 10))
    assert.equal((await d.select().from(assetRelationships).where(eq(assetRelationships.sourceAssetId, gw))).length, 5)
  } finally { w.t.close() }
})

test('inferRelationshipsForTenant clears and rebuilds 150 devices in statements under 100 parameters', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const t = w.tenantId
    const gw = await seedAsset(d, { tenantId: t, hostname: 'gateway', ipAddress: '10.3.0.1', deviceType: 'network', isInternetFacing: true })
    const nodeRows: (typeof topologyNodes.$inferInsert)[] = [{ tenantId: t, assetId: gw, nodeType: 'gateway', layer: 1, metadata: { ip_address: '10.3.0.1' } }]
    for (let i = 0; i < 149; i++) {
      const ip = `10.3.0.${i + 2}`
      const id = await seedAsset(d, { tenantId: t, hostname: `h${i}`, ipAddress: ip, deviceType: 'workstation' })
      nodeRows.push({ tenantId: t, assetId: id, nodeType: 'host', layer: 5, metadata: { ip_address: ip } })
    }
    for (let i = 0; i < nodeRows.length; i += 10) await d.insert(topologyNodes).values(nodeRows.slice(i, i + 10))
    const n = await inferRelationshipsForTenant(d, t)
    assert.equal(n, 149)
    assert.equal((await d.select().from(assetRelationships).where(eq(assetRelationships.sourceAssetId, gw))).length, 149)
    // again: the same result, nothing doubled
    assert.equal(await inferRelationshipsForTenant(d, t), 149)
    assert.equal((await d.select().from(assetRelationships)).length, 149)
    assert.equal(await inferRelationshipsForTenant(d, w.otherTenant), 0, 'a tenant without devices')
  } finally { w.t.close() }
})

test('a network agent\'s measured cables beat the guess (the map is read with its 30-day filter)', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const t = w.tenantId
    const sw = await seedAsset(d, { tenantId: t, hostname: 'sw', ipAddress: '10.4.0.2', deviceType: 'network', networkDevice: { seen_at: new Date().toISOString(), name: 'sw' } as never })
    const old = await seedAsset(d, { tenantId: t, hostname: 'old-sw', ipAddress: '10.4.0.3', deviceType: 'network', networkDevice: { seen_at: ago(40).toISOString(), name: 'old-sw' } as never })
    const pc = await seedAsset(d, { tenantId: t, hostname: 'pc', ipAddress: '10.4.0.9', deviceType: 'workstation' })
    await d.insert(networkLinks).values({ tenantId: t, aName: 'sw', aPort: 'g1', aAssetId: sw, bName: 'pc', bPort: 'eth0', bAssetId: pc, lastSeen: new Date() })
    await d.insert(networkLinks).values({ tenantId: t, aName: 'old-sw', aPort: 'g1', aAssetId: old, bName: 'pc', bPort: 'eth1', bAssetId: pc, lastSeen: ago(40) })
    await d.insert(topologyNodes).values([
      { tenantId: t, assetId: sw, nodeType: 'switch', layer: 3, metadata: { ip_address: '10.4.0.2' } },
      { tenantId: t, assetId: old, nodeType: 'switch', layer: 3, metadata: { ip_address: '10.4.0.3' } },
      { tenantId: t, assetId: pc, nodeType: 'host', layer: 5, metadata: { ip_address: '10.4.0.9' } },
    ])
    await inferRelationshipsForTenant(d, t)
    const edges = await d.select().from(assetRelationships).where(eq(assetRelationships.targetAssetId, pc))
    assert.deepEqual(edges.map((e) => [e.sourceAssetId, e.relationshipType]), [[sw, 'connects_to']], 'only the cable seen in the last 30 days places the PC')
    assert.deepEqual(edges[0]!.metadataJson, { source: 'network_agent' })
    assert.equal(edges[0]!.confidence, '1.00')
  } finally { w.t.close() }
})

test('POST / creates an edge, DELETE /:id removes it; tenants and duplicates are guarded', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const a = await seedAsset(d, { tenantId: w.tenantId, hostname: 'a' })
    const b = await seedAsset(d, { tenantId: w.tenantId, hostname: 'b' })
    const foreign = await seedAsset(d, { tenantId: w.otherTenant, hostname: 'f' })
    const created = await w.call('POST', '', { source_asset_id: a, target_asset_id: b, relationship_type: 'depends_on', confidence: 0.8 })
    assert.equal(created.status, 201)
    const body = await json(created)
    assert.deepEqual([body.sourceAssetId, body.targetAssetId, body.relationshipType, body.confidence], [a, b, 'depends_on', '0.80'])
    assert.equal(typeof body.confidence, 'string')
    assert.match(body.createdAt, ISO)
    assert.equal((await w.call('POST', '', { source_asset_id: a, target_asset_id: crypto.randomUUID(), relationship_type: 'depends_on' })).status, 404)
    assert.equal((await w.call('POST', '', { source_asset_id: a, target_asset_id: foreign, relationship_type: 'depends_on' })).status, 403)
    assert.equal((await w.call('POST', '', { source_asset_id: a, target_asset_id: b, relationship_type: 'depends_on' })).status, 500, 'the same edge twice breaks the unique index')
    assert.equal((await w.call('POST', '', { source_asset_id: a, target_asset_id: b, relationship_type: 'connects_to' })).status, 201, 'another type is another edge')
    // DELETE: another tenant's edge is not found
    const other2 = await seedAsset(d, { tenantId: w.otherTenant, hostname: 'f2' })
    const [fe] = await d.insert(assetRelationships).values(rel(foreign, other2)).returning()
    assert.equal((await w.call('DELETE', `/${fe!.relationshipId}`)).status, 404)
    assert.equal((await w.call('DELETE', `/${crypto.randomUUID()}`)).status, 404)
    const del = await w.call('DELETE', `/${body.relationshipId}`)
    assert.equal(del.status, 200)
    assert.deepEqual(await json(del), { message: 'Relationship deleted' })
    assert.equal((await d.select().from(assetRelationships).where(and(eq(assetRelationships.sourceAssetId, a), eq(assetRelationships.relationshipType, 'depends_on')))).length, 0)
    assert.ok((await d.select().from(assets)).length > 0)
    assert.equal(errors.unexpected([/POST \/ error/]).length, 0)
  } finally { errors.restore(); w.t.close() }
})
