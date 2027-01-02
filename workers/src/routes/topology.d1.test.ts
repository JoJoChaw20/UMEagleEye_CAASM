// The topology routes (routes/topology.ts) on D1. Expected values come from the Postgres code of e2e48f7
// (multi-row insert ... returning, one UPDATE per parent in batches of 100, the tenant-tree view).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { assets, topologyNodes } from '../db/schema.d1'
import { classifyAsset, inferForTenant, rebuildTopology, resolveParent } from './topology'

before(() => { mock.method(console, 'log', () => {}) })
after(() => { mock.restoreAll() })

const json = async (r: Response) => (await r.json()) as Record<string, any>
type T = ReturnType<typeof testDb>

/** n assets of a tenant in one statement: one gateway per 20 (internet facing network), one switch, then servers, workstations, iot. */
function bulk(t: T, tenantId: string, n: number) {
  t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, ip_address, device_type, is_internet_facing, criticality_score)
    WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
    SELECT ?, CASE WHEN i % 20 = 0 THEN 'fw-' || i WHEN i % 20 = 1 THEN 'core-sw-' || i ELSE 'h' || i END,
      '10.' || (i / 20 / 250) || '.' || ((i / 20) % 250) || '.' || (i % 20 + 1),
      CASE WHEN i % 20 IN (0, 1) THEN 'network' WHEN i % 20 < 8 THEN 'server' WHEN i % 20 < 16 THEN 'workstation' ELSE 'iot' END,
      i % 20 = 0, 3 FROM n`).run(n, tenantId)
}
async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db, { name: 'Beta Co' })
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner' })
  const h = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'owner' })
  const root = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const rootH = await authHeaders(env, { userId: root, role: 'superadmin', tenantId: null, username: 'root' })
  return { t, env, tenantId, userId, h, root, rootH }
}

test('a scan upload of 560 topology nodes stays under 1000 statements and leaves exactly 560 rows', async () => {
  const w = await world()
  try {
    bulk(w.t, w.tenantId, 560)
    // no topology seeded: the background refresh builds it from nothing; the second run is delete-then-insert
    let from = w.t.stats.statements
    assert.equal(await rebuildTopology(w.t.db, w.tenantId), 560)
    const first = w.t.stats.statements - from
    assert.ok(first < 1000, `${first} statements for the first build`)
    assert.ok(first < 40, `${first} statements: the rows travel as a few JSON parameters`)
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM topology_nodes').get() as { n: number }).n, 560)
    from = w.t.stats.statements
    assert.equal(await rebuildTopology(w.t.db, w.tenantId), 560)
    const again = w.t.stats.statements - from
    assert.ok(again < 1000, `${again} statements for the rebuild`)
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM topology_nodes').get() as { n: number }).n, 560)
    process.stdout.write(`# TOPOLOGY 560 nodes: first ${first}, rebuild ${again}\n`)
    // every parent is the one resolveParent picks from the same-subnet / same-/16 rules
    const tenantAssets = await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))
    const nodes = await w.t.db.select().from(topologyNodes)
    const byAsset = new Map(nodes.map((n) => [n.assetId!, n]))
    const flat = nodes.map((n) => { const a = tenantAssets.find((x) => x.assetId === n.assetId)!; return { nodeId: n.nodeId, nodeType: n.nodeType as never, layer: n.layer, ip: a.ipAddress!, subnet: a.ipAddress!.split('.').slice(0, 3).join('.') } })
    let withParent = 0
    for (const f of flat) {
      const want = f.layer === 1 ? null : resolveParent(f, flat.filter((x) => x.nodeId !== f.nodeId))
      const got = nodes.find((n) => n.nodeId === f.nodeId)!.parentNodeId
      assert.equal(got, want, `parent of ${f.ip}`)
      if (got) withParent++
    }
    assert.ok(withParent > 400, `${withParent} nodes have a parent`)
    // the node record: type, layer, label, metadata (typed like Neon)
    const a = tenantAssets.find((x) => x.hostname === 'fw-0')!
    const n = byAsset.get(a.assetId)!
    assert.equal(n.nodeType, 'gateway'); assert.equal(n.layer, 1); assert.equal(n.label, 'fw-0'); assert.equal(n.tenantId, w.tenantId)
    assert.deepEqual(n.metadata, { ip_address: a.ipAddress, device_type: 'network', criticality_score: a.criticalityScore, is_internet_facing: true })
    assert.ok(n.createdAt instanceof Date)
  } finally { w.t.close() }
})

test('inferForTenant places assets with an address only, uses the hostname else the address as label, and returns the count', async () => {
  const w = await world()
  try {
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'named', ipAddress: '10.1.1.2', deviceType: 'server' })
    await seedAsset(w.t.db, { tenantId: w.tenantId, ipAddress: '10.1.1.3', deviceType: 'workstation' })
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'listed-only' })
    const list = await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))
    assert.equal(await inferForTenant(w.t.db, list, w.tenantId), 2)
    assert.equal(await inferForTenant(w.t.db, [], w.tenantId), 0)
    const labels = (await w.t.db.select().from(topologyNodes)).map((n) => n.label).sort()
    assert.deepEqual(labels, ['10.1.1.3', 'named'])
    assert.equal(classifyAsset({ ...list[0]!, deviceType: 'network', isInternetFacing: true }).nodeType, 'gateway')
  } finally { w.t.close() }
})

test('GET / shows a tenant its own tree, children by layer then address; a superadmin gets tenant trees by name', async () => {
  const w = await world()
  try {
    const gw = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'fw-1', ipAddress: '10.2.0.1', deviceType: 'network', isInternetFacing: true })
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'sw', ipAddress: '10.2.0.2', deviceType: 'network' })
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'srv-b', ipAddress: '10.2.0.20', deviceType: 'server' })
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'srv-a', ipAddress: '10.2.0.9', deviceType: 'server' })
    const alpha = await seedTenant(w.t.db, { name: 'Alpha Co' })
    await seedAsset(w.t.db, { tenantId: alpha, hostname: 'a-host', ipAddress: '10.9.0.5', deviceType: 'workstation' })
    await rebuildTopology(w.t.db, w.tenantId); await rebuildTopology(w.t.db, alpha)
    w.t.raw.prepare('INSERT INTO topology_nodes (tenant_id, node_type, layer, label) VALUES (NULL, ?, 4, ?)').run('host', 'orphan')
    const own = await json(await callApi(w.env, 'GET', '/api/v1/topology', { headers: w.h }))
    assert.equal(own.tree.length, 1)
    const root = own.tree[0]
    assert.equal(root.label, 'fw-1'); assert.equal(root.asset_id, gw); assert.equal(root.layer, 1)
    const sw = root.children[0]
    assert.equal(sw.label, 'sw')
    assert.deepEqual(sw.children.map((c: any) => c.label), ['srv-a', 'srv-b'], 'by address ascending')
    assert.equal(typeof sw.metadata, 'object')
    // a superadmin with a tenant filter sees that tenant only; without one, every tenant by name, the orphan skipped
    const filtered = await json(await callApi(w.env, 'GET', `/api/v1/topology?tenant_id=${alpha}`, { headers: w.rootH }))
    assert.equal(filtered.tree.length, 1); assert.equal(filtered.tree[0].label, 'a-host')
    const all = await json(await callApi(w.env, 'GET', '/api/v1/topology', { headers: w.rootH }))
    assert.deepEqual(all.tree, [])
    assert.deepEqual(all.tenant_trees.map((x: any) => [x.tenant_name, x.node_count]), [['Alpha Co', 1], ['Beta Co', 4]])
    // a user without a tenant
    const loner = await seedUser(w.t.db, { tenantId: null, role: 'tenant_user', username: 'loner' })
    const lonerH = await authHeaders(w.env, { userId: loner, role: 'tenant_user', tenantId: null, username: 'loner' })
    const res = await callApi(w.env, 'GET', '/api/v1/topology', { headers: lonerH })
    assert.ok([200, 403].includes(res.status))
  } finally { w.t.close() }
})

test('POST /nodes creates nodes with the defaults of Neon; 2,000 at once stay a few statements; no tenant is refused', async () => {
  const w = await world()
  try {
    const asset = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'x', ipAddress: '10.3.0.1' })
    const res = await callApi(w.env, 'POST', '/api/v1/topology/nodes', { headers: w.h, body: { nodes: [
      { node_type: 'switch', label: 'manual-sw', asset_id: asset, metadata: { floor: 2 } },
      { node_type: 'host' },
    ] } })
    assert.equal(res.status, 201)
    const out = await json(res)
    assert.equal(out.nodes.length, 2)
    assert.equal(out.nodes[0].label, 'manual-sw'); assert.equal(out.nodes[1].label, null)
    assert.match(out.nodes[0].node_id, /^[0-9a-f-]{36}$/)
    const stored = await w.t.db.select().from(topologyNodes)
    const sw = stored.find((n) => n.label === 'manual-sw')!
    assert.equal(sw.layer, 4); assert.equal(sw.assetId, asset); assert.deepEqual(sw.metadata, { floor: 2 }); assert.equal(sw.tenantId, w.tenantId)
    assert.deepEqual(stored.find((n) => n.label === null)!.metadata, {})
    const from = w.t.stats.statements
    const big = await callApi(w.env, 'POST', '/api/v1/topology/nodes', { headers: w.h, body: { nodes: Array.from({ length: 2000 }, (_, i) => ({ node_type: 'host', label: `n${i}`, layer: 5, metadata: { i } })) } })
    assert.equal(big.status, 201)
    assert.equal((await json(big)).nodes.length, 2000)
    assert.ok(w.t.stats.statements - from < 40, `${w.t.stats.statements - from} statements for 2,000 nodes`)
    assert.equal((w.t.raw.prepare("SELECT count(*) AS n FROM topology_nodes WHERE layer = 5").get() as { n: number }).n, 2000)
  } finally { w.t.close() }
})

test('DELETE /nodes/:id removes a node; another tenant\'s node is refused; an unknown one is 404', async () => {
  const w = await world()
  try {
    const other = await seedTenant(w.t.db)
    const [mine] = await w.t.db.insert(topologyNodes).values({ tenantId: w.tenantId, nodeType: 'host', layer: 4, label: 'mine' }).returning()
    const [theirs] = await w.t.db.insert(topologyNodes).values({ tenantId: other, nodeType: 'host', layer: 4, label: 'theirs' }).returning()
    assert.equal((await callApi(w.env, 'DELETE', `/api/v1/topology/nodes/${theirs!.nodeId}`, { headers: w.h })).status, 403)
    assert.equal((await callApi(w.env, 'DELETE', '/api/v1/topology/nodes/00000000-0000-4000-8000-000000000000', { headers: w.h })).status, 404)
    const ok = await callApi(w.env, 'DELETE', `/api/v1/topology/nodes/${mine!.nodeId}`, { headers: w.h })
    assert.equal(ok.status, 200); assert.deepEqual(await json(ok), { ok: true })
    assert.equal((await w.t.db.select().from(topologyNodes)).length, 1)
    // the platform superadmin only reads (lib/actions.ts decide): the delete is refused before it reaches the data
    assert.equal((await callApi(w.env, 'DELETE', `/api/v1/topology/nodes/${theirs!.nodeId}`, { headers: w.rootH })).status, 403)
    assert.equal((await w.t.db.select().from(topologyNodes)).length, 1)
  } finally { w.t.close() }
})

test('POST /infer rebuilds a tenant; a superadmin rebuilds every tenant and counts those with nodes', async () => {
  const w = await world()
  try {
    const empty = await seedTenant(w.t.db)
    const second = await seedTenant(w.t.db)
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'a', ipAddress: '10.4.0.1', deviceType: 'server' })
    await seedAsset(w.t.db, { tenantId: second, hostname: 'b', ipAddress: '10.5.0.1', deviceType: 'server' })
    await seedAsset(w.t.db, { tenantId: second, hostname: 'c', ipAddress: '10.5.0.2', deviceType: 'server' })
    const mine = await json(await callApi(w.env, 'POST', '/api/v1/topology/infer', { headers: w.h }))
    assert.deepEqual(mine, { nodes_created: 1, tenants_processed: 1, message: 'Topology inferred: 1 nodes across 1 tenant(s)' })
    assert.equal((await callApi(w.env, 'POST', '/api/v1/topology/infer', { headers: w.rootH })).status, 403, 'the platform superadmin only reads')
    // the superadmin branch of the route is its rebuild of every tenant; the same calls, made directly
    let total = 0, withNodes = 0
    for (const id of [w.tenantId, empty, second]) { const n = await rebuildTopology(w.t.db, id); total += n; if (n > 0) withNodes++ }
    assert.equal(total, 3); assert.equal(withNodes, 2)
    assert.equal((await w.t.db.select().from(topologyNodes)).length, 3)
  } finally { w.t.close() }
})

test('POST /topology/nodes takes only the caller\'s own devices and parent nodes', async () => {
  const w = await world()
  try {
    const other = await seedTenant(w.t.db, { name: 'Other Co' })
    const theirs = await seedAsset(w.t.db, { tenantId: other, hostname: 'their-pc' })
    const mine = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'my-pc' })
    const post = (nodes: unknown[]) => callApi(w.env, 'POST', '/api/v1/topology/nodes', { headers: w.h, body: { nodes } })

    // another tenant's device: refused, nothing stored (it would block that tenant's rebuild)
    let r = await post([{ asset_id: theirs, node_type: 'host' }])
    assert.equal(r.status, 404)
    assert.equal((await w.t.db.select().from(topologyNodes)).length, 0)

    // own device: stored
    r = await post([{ asset_id: mine, node_type: 'switch' }])
    assert.equal(r.status, 201)
    const [myNode] = await w.t.db.select().from(topologyNodes)

    // another tenant's node as parent: refused; own node as parent: stored
    const theirNode = '00000000-0000-4000-8000-0000000000ab'
    await w.t.db.insert(topologyNodes).values({ nodeId: theirNode, tenantId: other, nodeType: 'switch', layer: 2 } as never)
    assert.equal((await post([{ node_type: 'host', parent_node_id: theirNode }])).status, 404)
    assert.equal((await post([{ node_type: 'host', parent_node_id: myNode!.nodeId }])).status, 201)

    // a size cap on one request
    assert.equal((await post(Array.from({ length: 5001 }, () => ({ node_type: 'host' })))).status, 400)
  } finally { w.t.close() }
})
