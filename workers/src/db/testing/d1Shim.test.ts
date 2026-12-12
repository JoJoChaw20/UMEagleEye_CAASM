import test from 'node:test'
import assert from 'node:assert/strict'
import { eq, inArray } from 'drizzle-orm'
import { assets, tenants } from '../schema.d1'
import { testDb } from './sqliteDb'

const T1 = '11111111-1111-4111-8111-111111111111'

test('drizzle d1 driver over the shim selects, inserts, batches and counts statements', async () => {
  const t = testDb()
  try {
    assert.equal(t.stats.statements, 0)
    await t.db.insert(tenants).values({ tenantId: T1, name: 'One', slug: 'one' })
    const [one] = await t.db.select().from(tenants).where(eq(tenants.tenantId, T1))
    assert.equal(one!.name, 'One')
    assert.equal(t.stats.statements, 2)
    const out = await t.db.batch([
      t.db.insert(assets).values({ assetId: 'a1', tenantId: T1 }),
      t.db.select({ id: assets.assetId }).from(assets),
    ])
    assert.deepEqual(out[1], [{ id: 'a1' }])
    assert.equal(t.stats.statements, 4)
  } finally { t.close() }
})

test('the shim refuses 101 parameters, BEGIN, and a Date parameter', async () => {
  const t = testDb()
  try {
    const ids = Array.from({ length: 101 }, (_, i) => `id-${i}`)
    await assert.rejects(t.db.select().from(assets).where(inArray(assets.assetId, ids)), /D1 limit: 101 bound parameters/)
    await assert.rejects(t.d1.prepare('BEGIN').run(), /D1 limit: transaction statements/)
    await assert.rejects(t.d1.prepare('SELECT ?').bind(new Date()).all(), /D1_TYPE_ERROR/)
  } finally { t.close() }
})

test('raw() keeps duplicate column names', async () => {
  const t = testDb()
  try {
    const out = await t.d1.prepare('SELECT 1 AS x, 2 AS x').raw({ columnNames: true })
    assert.deepEqual(out, [['x', 'x'], [1, 2]])
  } finally { t.close() }
})

test('concurrent batches both succeed, and a failed batch does not roll back a concurrent statement', async () => {
  const t = testDb()
  try {
    await t.db.insert(tenants).values({ tenantId: T1, name: 'One', slug: 'one' })
    await Promise.all([
      t.db.batch([t.db.insert(assets).values({ assetId: 'b1', tenantId: T1 })]),
      t.db.batch([t.db.insert(assets).values({ assetId: 'b2', tenantId: T1 })]),
    ])
    const [bad, solo] = await Promise.allSettled([
      t.db.batch([
        t.db.insert(assets).values({ assetId: 'c1', tenantId: T1 }),
        t.db.insert(assets).values({ assetId: 'c1', tenantId: T1 }),
      ]),
      t.db.insert(assets).values({ assetId: 'solo', tenantId: T1 }),
    ])
    assert.equal(bad.status, 'rejected')
    assert.equal(solo.status, 'fulfilled')
    const ids = (await t.db.select({ id: assets.assetId }).from(assets)).map((r) => r.id).sort()
    assert.deepEqual(ids, ['b1', 'b2', 'solo'])
  } finally { t.close() }
})
