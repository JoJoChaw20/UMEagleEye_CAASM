// rebuildTopology replaces a tenant's topology atomically: an interruption leaves the whole old or the whole new topology.
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { rebuildAllTopologies, rebuildTopology } from './topology'

before(() => { mock.method(console, 'log', () => {}) })
after(() => { mock.restoreAll() })

type T = ReturnType<typeof testDb>
type Row = { node_id: string; asset_id: string; parent_node_id: string | null; node_type: string; layer: number; label: string; metadata: string }

function bulk(t: T, tenantId: string, n: number, prefix = 'h') {
  t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, ip_address, device_type, is_internet_facing, criticality_score)
    WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
    SELECT ?, CASE WHEN i % 20 = 0 THEN 'fw-' || i WHEN i % 20 = 1 THEN 'core-sw-' || i ELSE ? || i END,
      '10.' || (i / 20 / 250) || '.' || ((i / 20) % 250) || '.' || (i % 20 + 1),
      CASE WHEN i % 20 IN (0, 1) THEN 'network' WHEN i % 20 < 8 THEN 'server' WHEN i % 20 < 16 THEN 'workstation' ELSE 'iot' END,
      i % 20 = 0, 3 FROM n`).run(n, tenantId, prefix)
}
const rows = (t: T, tenantId: string) => t.raw.prepare(
  'SELECT node_id, asset_id, parent_node_id, node_type, layer, label, metadata FROM topology_nodes WHERE tenant_id = ? ORDER BY asset_id',
).all(tenantId) as Row[]
/** Structure independent of the node ids: per asset, type/layer/label/metadata and the asset of its parent. */
function shape(list: Row[]) {
  const assetOf = new Map(list.map((r) => [r.node_id, r.asset_id]))
  return list.map((r) => [r.asset_id, r.node_type, r.layer, r.label, r.metadata, r.parent_node_id ? assetOf.get(r.parent_node_id) : null])
}
const boom = (t: T, label: string) => t.raw.exec(`CREATE TRIGGER boom BEFORE INSERT ON topology_nodes WHEN NEW.label = '${label}'
  BEGIN SELECT RAISE(ABORT, 'boom'); END`)
async function world(n = 60) {
  const t = testDb()
  const tenantId = await seedTenant(t.db, { name: 'Beta Co' })
  bulk(t, tenantId, n)
  return { t, tenantId }
}

test('a failing insert in the batch leaves the complete old topology (same node ids)', async () => {
  const w = await world()
  try {
    await rebuildTopology(w.t.db, w.tenantId)
    const before = rows(w.t, w.tenantId)
    assert.equal(before.length, 60)
    w.t.raw.prepare("UPDATE assets SET hostname = 'boom' WHERE hostname = 'h59'").run()
    boom(w.t, 'boom')
    await assert.rejects(rebuildTopology(w.t.db, w.tenantId), /boom/)
    assert.deepEqual(rows(w.t, w.tenantId), before)
  } finally { w.t.close() }
})

test('a failure in a later insert chunk (1200 nodes, 3 chunks) leaves the old topology', async () => {
  const w = await world(1200)
  try {
    await rebuildTopology(w.t.db, w.tenantId)
    const ids = rows(w.t, w.tenantId).map((r) => r.node_id)
    assert.equal(ids.length, 1200)
    w.t.raw.prepare("UPDATE assets SET hostname = 'boom' WHERE hostname = 'h1199'").run()
    boom(w.t, 'boom')
    await assert.rejects(rebuildTopology(w.t.db, w.tenantId), /boom/)
    assert.deepEqual(rows(w.t, w.tenantId).map((r) => r.node_id), ids)
  } finally { w.t.close() }
})

test('a normal rebuild gives the same nodes as the first build, in one batch of delete + inserts', async () => {
  const w = await world(1200)
  try {
    assert.equal(await rebuildTopology(w.t.db, w.tenantId), 1200)
    const first = rows(w.t, w.tenantId)
    const from = w.t.stats.statements
    assert.equal(await rebuildTopology(w.t.db, w.tenantId), 1200)
    assert.ok(w.t.stats.statements - from < 12, `${w.t.stats.statements - from} statements`)
    const again = rows(w.t, w.tenantId)
    assert.equal(again.length, 1200)
    assert.deepEqual(shape(again), shape(first))
    assert.notEqual(again[0]!.node_id, first[0]!.node_id, 'rows are replaced, ids are new')
  } finally { w.t.close() }
})

test('a tenant with no addressable device ends with an empty topology and 0', async () => {
  const w = await world(30)
  try {
    await rebuildTopology(w.t.db, w.tenantId)
    assert.equal(rows(w.t, w.tenantId).length, 30)
    w.t.raw.prepare('UPDATE assets SET ip_address = NULL').run()
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'listed-only' })
    assert.equal(await rebuildTopology(w.t.db, w.tenantId), 0)
    assert.equal(rows(w.t, w.tenantId).length, 0)
  } finally { w.t.close() }
})

test('other tenants keep their topology, also when this tenant fails', async () => {
  const w = await world(40)
  try {
    const other = await seedTenant(w.t.db, { name: 'Alpha Co' })
    bulk(w.t, other, 25, 'o')
    await rebuildTopology(w.t.db, other)
    await rebuildTopology(w.t.db, w.tenantId)
    const alpha = rows(w.t, other)
    assert.equal(alpha.length, 25)
    await rebuildTopology(w.t.db, w.tenantId)
    assert.deepEqual(rows(w.t, other), alpha)
    w.t.raw.prepare("UPDATE assets SET hostname = 'boom' WHERE hostname = 'h39'").run()
    boom(w.t, 'boom')
    await assert.rejects(rebuildTopology(w.t.db, w.tenantId))
    assert.deepEqual(rows(w.t, other), alpha)
    assert.equal(rows(w.t, w.tenantId).length, 40)
  } finally { w.t.close() }
})

test('over the statement cap: stepwise path gives the same result, keeps node ids, drops removed devices', async () => {
  const w = await world(1200)
  try {
    await rebuildTopology(w.t.db, w.tenantId)
    const first = rows(w.t, w.tenantId)
    const firstIds = new Set(first.map((r) => r.node_id))
    w.t.raw.prepare("DELETE FROM assets WHERE hostname = 'h1199'").run()
    w.t.raw.prepare("UPDATE assets SET device_type = 'server' WHERE hostname = 'h30'").run()
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'fresh', ipAddress: '10.9.9.9', deviceType: 'server' })
    assert.equal(await rebuildTopology(w.t.db, w.tenantId, { maxBatchStatements: 2 }), 1200)
    const after = rows(w.t, w.tenantId)
    assert.equal(after.length, 1200)
    assert.equal(after.filter((r) => !firstIds.has(r.node_id)).length, 1, 'only the new device has a new id')
    assert.ok(!after.some((r) => r.label === 'h1199'))
    // the same rows as a plain rebuild of the same assets
    const stepShape = shape(after)
    await rebuildTopology(w.t.db, w.tenantId)
    assert.deepEqual(shape(rows(w.t, w.tenantId)), stepShape)
  } finally { w.t.close() }
})

test('over the cap, a failure part way never leaves the tenant without topology', async () => {
  const w = await world(1200)
  try {
    await rebuildTopology(w.t.db, w.tenantId)
    const ids = rows(w.t, w.tenantId).map((r) => r.node_id)
    w.t.raw.prepare("UPDATE assets SET hostname = 'boom' WHERE hostname = 'h1199'").run()
    // reusing ids means the upsert's conflict path runs, not an insert: make the failure a bad parent-less type instead
    w.t.raw.exec(`CREATE TRIGGER boom2 BEFORE UPDATE ON topology_nodes WHEN NEW.label = 'boom' BEGIN SELECT RAISE(ABORT, 'boom'); END`)
    await assert.rejects(rebuildTopology(w.t.db, w.tenantId, { maxBatchStatements: 2 }), /boom/)
    const left = rows(w.t, w.tenantId).map((r) => r.node_id)
    assert.equal(left.length, 1200)
    assert.deepEqual(left.sort(), [...ids].sort())
  } finally { w.t.close() }
})

test('fallback upsert refreshes updated_at', async () => {
  const w = await world(30)
  try {
    await rebuildTopology(w.t.db, w.tenantId)
    w.t.raw.prepare("UPDATE topology_nodes SET updated_at = '2000-01-01T00:00:00.000Z'").run()
    await rebuildTopology(w.t.db, w.tenantId, { maxBatchStatements: 1 })
    const n = w.t.raw.prepare("SELECT count(*) AS n FROM topology_nodes WHERE updated_at < '2001-01-01'").get() as { n: number }
    assert.equal(n.n, 0)
  } finally { w.t.close() }
})

test('rebuildAllTopologies: end state as the old delete-all (all rebuilt, deviceless tenant empty, NULL-tenant rows gone)', async () => {
  const w = await world(20)
  try {
    const b = await seedTenant(w.t.db, { name: 'B' })
    const c = await seedTenant(w.t.db, { name: 'C' })
    bulk(w.t, b, 10, 'b')
    await seedAsset(w.t.db, { tenantId: c, hostname: 'x', ipAddress: '10.7.0.1', deviceType: 'server' })
    for (const id of [w.tenantId, b, c]) await rebuildTopology(w.t.db, id)
    w.t.raw.prepare('UPDATE assets SET ip_address = NULL WHERE tenant_id = ?').run(c) // old rows, zero addressable devices now
    w.t.raw.prepare("INSERT INTO topology_nodes (tenant_id, node_type, layer, label) VALUES (NULL, 'host', 4, 'orphan')").run()
    assert.deepEqual(await rebuildAllTopologies(w.t.db), { totalNodes: 30, tenantsProcessed: 2 })
    assert.equal(rows(w.t, w.tenantId).length, 20)
    assert.equal(rows(w.t, b).length, 10)
    assert.equal(rows(w.t, c).length, 0)
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM topology_nodes').get() as { n: number }).n, 30)
  } finally { w.t.close() }
})

test('rebuildAllTopologies: a failure after the first tenant leaves the other tenants old topology intact', async () => {
  const w = await world(20)
  try {
    const b = await seedTenant(w.t.db, { name: 'B' })
    bulk(w.t, b, 10, 'b')
    const all = [w.tenantId, b]
    for (const id of all) await rebuildTopology(w.t.db, id)
    const [oldA, oldB] = [rows(w.t, w.tenantId), rows(w.t, b)]
    w.t.raw.prepare("INSERT INTO topology_nodes (tenant_id, node_type, layer, label) VALUES (NULL, 'host', 4, 'orphan')").run()
    // the tenants are rebuilt in table order; the one that fails is the second of the two
    const failing = (w.t.raw.prepare('SELECT tenant_id FROM tenants ORDER BY rowid').all() as { tenant_id: string }[]).map((r) => r.tenant_id)
    const second = failing.filter((id) => all.includes(id))[1]!
    w.t.raw.prepare("UPDATE assets SET hostname = 'boom' WHERE tenant_id = ? AND hostname LIKE '%1'").run(second)
    boom(w.t, 'boom')
    await assert.rejects(rebuildAllTopologies(w.t.db), /boom/)
    const first = failing.find((id) => all.includes(id))!
    const [curA, curB] = [rows(w.t, w.tenantId), rows(w.t, b)]
    assert.equal((second === b ? curB : curA).length, (second === b ? oldB : oldA).length)
    assert.deepEqual(second === b ? curB : curA, second === b ? oldB : oldA, 'failed tenant: old rows intact')
    assert.equal((first === w.tenantId ? curA : curB).length, first === w.tenantId ? 20 : 10, 'first tenant not emptied')
  } finally { w.t.close() }
})

test('rebuildAllTopologies: a legacy NULL-tenant node holding a tenant asset_id does not block the rebuild', async () => {
  const w = await world(5)
  try {
    const assetId = (w.t.raw.prepare('SELECT asset_id FROM assets WHERE tenant_id = ? LIMIT 1').get(w.tenantId) as { asset_id: string }).asset_id
    w.t.raw.prepare("INSERT INTO topology_nodes (tenant_id, asset_id, node_type, layer, label) VALUES (NULL, ?, 'host', 4, 'legacy')").run(assetId)
    await rebuildAllTopologies(w.t.db)
    assert.equal(rows(w.t, w.tenantId).length, 5)
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM topology_nodes WHERE tenant_id IS NULL').get() as { n: number }).n, 0)
  } finally { w.t.close() }
})
