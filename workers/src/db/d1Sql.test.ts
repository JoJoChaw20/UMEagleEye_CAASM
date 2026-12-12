import test from 'node:test'
import assert from 'node:assert/strict'
import { lt, sql } from 'drizzle-orm'
import { assets } from './schema.d1'
import { testDb } from './testing/sqliteDb'
import { seedAsset, seedTenant } from './testing/seed'
import { ascPg, chunkFor, ciLike, csLike, descPg, inJson, isoShift, jsonMerge, likeToGlob, rawStatement, row, rows } from './d1Sql'

test('inJson matches 150 ids in one parameter', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const ids: string[] = []
    for (let i = 0; i < 150; i++) ids.push(await seedAsset(t.db, { tenantId }))
    const before = t.stats.statements
    const got = await t.db.select().from(assets).where(inJson(assets.assetId, ids))
    assert.equal(got.length, 150)
    assert.equal(t.stats.statements - before, 1)
    assert.equal(t.db.select().from(assets).where(inJson(assets.assetId, ids)).toSQL().params.length, 1)
    assert.equal((await t.db.select().from(assets).where(inJson(assets.assetId, []))).length, 0)
  } finally { t.close() }
})

test('ascPg puts NULL last and descPg puts NULL first', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    for (const hostname of ['b', null, 'a']) await seedAsset(t.db, { tenantId, hostname })
    const asc = await t.db.select({ h: assets.hostname }).from(assets).orderBy(ascPg(assets.hostname))
    assert.deepEqual(asc.map((r) => r.h), ['a', 'b', null])
    const desc = await t.db.select({ h: assets.hostname }).from(assets).orderBy(descPg(assets.hostname))
    assert.deepEqual(desc.map((r) => r.h), [null, 'b', 'a'])
  } finally { t.close() }
})

test('csLike is case-sensitive and ciLike is not', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    for (const hostname of ['HostA', 'hosta']) await seedAsset(t.db, { tenantId, hostname })
    const cs = await t.db.select({ h: assets.hostname }).from(assets).where(csLike(assets.hostname, 'Host%'))
    assert.deepEqual(cs.map((r) => r.h), ['HostA'])
    const ci = await t.db.select({ h: assets.hostname }).from(assets).where(ciLike(assets.hostname, 'host%'))
    assert.deepEqual(ci.map((r) => r.h).sort(), ['HostA', 'hosta'])
    assert.equal(likeToGlob('a_b%[x]*'), 'a?b*[[]x][*]')
  } finally { t.close() }
})

test('isoShift compares as text with stored timestamps', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const day = 86_400_000
    const old = await seedAsset(t.db, { tenantId, createdAt: new Date(Date.now() - 8 * day) })
    await seedAsset(t.db, { tenantId, createdAt: new Date(Date.now() - 6 * day) })
    const got = await t.db.select({ id: assets.assetId }).from(assets).where(lt(assets.createdAt, isoShift('-7 days')))
    assert.deepEqual(got.map((r) => r.id), [old])
    assert.throws(() => isoShift('7 days'))
  } finally { t.close() }
})

test('rows decodes bool, json, int and decimal like Neon', async () => {
  const t = testDb()
  try {
    const q = sql`SELECT 1 AS b, '{"a":1}' AS j, 9.8 AS d, 5 AS n`
    const got = await rows<{ b: boolean; j: { a: number }; d: string; n: string }>(t.db, q,
      { b: 'bool', j: 'json', d: ['decimal', 1], n: 'string' })
    assert.deepEqual(got, [{ b: true, j: { a: 1 }, d: '9.8', n: '5' }])
    assert.deepEqual(await row(t.db, sql`SELECT NULL AS b`, { b: 'bool' }), { b: null })
  } finally { t.close() }
})

test('chunkFor keeps every chunk under 100 parameters', () => {
  const list = Array.from({ length: 250 }, (_, i) => i)
  const chunks = chunkFor(list, 7)
  assert.equal(chunks[0]!.length, 14)
  assert.equal(chunks.length, 18)
  assert.ok(chunks.every((c) => c.length * 7 <= 100))
  assert.deepEqual(chunks.flat(), list)
})

test('jsonMerge replaces top-level keys and keeps nulls and nested objects whole, like jsonb ||', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId, osInfo: { keep: 1, nested: { a: 1, b: 2 }, old: 'x' } })
    const b = await seedAsset(t.db, { tenantId })
    const patch = { old: 'y', nested: { a: 9 }, gone: null, list: [1, null] }
    await t.db.update(assets).set({ osInfo: jsonMerge(assets.osInfo, patch) as never })
    const got = await t.db.select({ id: assets.assetId, os: assets.osInfo }).from(assets)
    assert.deepEqual(got.find((r) => r.id === a)!.os, { keep: 1, nested: { a: 9 }, old: 'y', gone: null, list: [1, null] })
    assert.deepEqual(got.find((r) => r.id === b)!.os, { old: 'y', nested: { a: 9 }, gone: null, list: [1, null] })
    assert.throws(() => jsonMerge(assets.osInfo, { "a'b": 1 }), /unsupported key/)
  } finally { t.close() }
})

test('rawStatement runs inside db.batch with parameters', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId, hostname: 'a' })
    const b = await seedAsset(t.db, { tenantId, hostname: 'b' })
    await t.db.batch([
      rawStatement(t.db, sql`UPDATE assets SET hostname = ${'renamed'} WHERE asset_id = ${a}`),
      rawStatement(t.db, sql`DELETE FROM assets WHERE asset_id = ${b}`),
    ])
    assert.deepEqual((await t.db.select({ h: assets.hostname }).from(assets)).map((r) => r.h), ['renamed'])
  } finally { t.close() }
})
