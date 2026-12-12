import test from 'node:test'
import assert from 'node:assert/strict'
import { desc, eq, gte, inArray, sql } from 'drizzle-orm'
import { assets, cveFindings, kgNodesD1, tenants } from '../schema.d1'
import { guardD1, testDb } from './sqliteDb'

const T1 = '11111111-1111-4111-8111-111111111111'

test('testDb inserts and reads a tenant through Drizzle with schema.d1 names', async () => {
  const { db, close } = testDb()
  try {
    await db.insert(tenants).values({ tenantId: T1, name: 'One', slug: 'one' })
    const [t] = await db.select().from(tenants).where(eq(tenants.tenantId, T1))
    assert.equal(t!.name, 'One')
    assert.equal(t!.isActive, true)
    assert.ok(t!.createdAt instanceof Date && !Number.isNaN(t!.createdAt.getTime()))
  } finally { close() }
})

test('testDb keeps both columns of a join that share a name', async () => {
  const { db, close } = testDb()
  try {
    await db.insert(tenants).values({ tenantId: T1, name: 'One', slug: 'one' })
    await db.insert(assets).values({ assetId: 'a1', tenantId: T1 })
    const rows = await db.select({ a: assets.tenantId, t: tenants.tenantId }).from(assets)
      .innerJoin(tenants, eq(tenants.tenantId, assets.tenantId))
    assert.deepEqual(rows, [{ a: T1, t: T1 }])
  } finally { close() }
})

test('guardD1 rejects 101 parameters', async () => {
  const { db, close } = testDb()
  try {
    const ids = Array.from({ length: 101 }, (_, i) => `id-${i}`)
    await assert.rejects(db.select().from(assets).where(inArray(assets.assetId, ids)), /D1 limit: 101 bound parameters/)
    await db.select().from(assets).where(inArray(assets.assetId, ids.slice(0, 100)))
  } finally { close() }
})

test('guardD1 rejects a statement over 100,000 bytes', async () => {
  const { db, close } = testDb()
  try {
    await assert.rejects(db.run(sql.raw(`SELECT '${'x'.repeat(100_001)}'`)), /D1 limit: statement is 100010 bytes/)
  } finally { close() }
  assert.doesNotThrow(() => guardD1('SELECT 1', [1, 2]))
})

test('db.batch runs all statements or none', async () => {
  const { db, raw, close } = testDb()
  try {
    await assert.rejects(db.batch([
      db.insert(tenants).values({ tenantId: T1, name: 'One', slug: 'one' }),
      db.insert(kgNodesD1).values({ key: 'k', visibility: 'bogus', type: 'doc', title: 't' }),
    ]), /CHECK constraint failed/)
    assert.equal((raw.prepare('SELECT count(*) AS n FROM tenants').get() as { n: number }).n, 0)
    await db.batch([db.insert(tenants).values({ tenantId: T1, name: 'One', slug: 'one' })])
    assert.equal((raw.prepare('SELECT count(*) AS n FROM tenants').get() as { n: number }).n, 1)
  } finally { close() }
})

test('testDb has the post-load triggers', () => {
  const { raw, close } = testDb()
  try {
    raw.exec(`INSERT INTO tenants (tenant_id, name, slug) VALUES ('${T1}', 'One', 'one')`)
    raw.exec(`INSERT INTO assets (asset_id, tenant_id) VALUES ('a1', '${T1}')`)
    assert.equal((raw.prepare(`SELECT count(*) AS n FROM kg_outbox WHERE table_name = 'assets'`).get() as { n: number }).n, 1)
  } finally { close() }
})

test('testDb refuses a Date or other object parameter, as D1 does (final review I1)', async () => {
  const { db, close } = testDb()
  try {
    await assert.rejects(db.all(sql`SELECT ${new Date()} AS d`), /D1_TYPE_ERROR/)
    await assert.rejects(db.all(sql`SELECT ${{ a: 1 }} AS d`), /D1_TYPE_ERROR/)
    assert.deepEqual(await db.all(sql`SELECT ${new Uint8Array([1])} IS NOT NULL AS ok`), [{ ok: 1 }])
  } finally { close() }
})

test('testDb refuses BEGIN/COMMIT/SAVEPOINT, so db.transaction fails as on D1 (final review I2)', async () => {
  const { db, close } = testDb()
  try {
    await assert.rejects(db.transaction(async (tx) => { await tx.insert(tenants).values({ name: 'x', slug: 'x' }) }),
      /D1 limit: transaction statements/)
    assert.throws(() => guardD1('  savepoint a', []), /D1 limit: transaction statements/)
    assert.doesNotThrow(() => guardD1('SELECT 1 AS begin_at', []))
  } finally { close() }
})

test('decimal columns sort and compare as numbers and read back as Postgres strings (final review I3)', async () => {
  const { db, raw, close } = testDb()
  try {
    raw.exec(`INSERT INTO tenants (tenant_id, name, slug) VALUES ('${T1}', 'One', 'one')`)
    raw.exec(`INSERT INTO assets (asset_id, tenant_id) VALUES ('a1', '${T1}')`)
    raw.exec(`INSERT INTO events (event_id, asset_id, event_type, severity) VALUES ('e1', 'a1', 'cve_detected', 'high')`)
    for (const [i, cvss] of ['9.8', '10.0', '7.5', '0.0'].entries()) {
      await db.insert(cveFindings).values({ eventId: 'e1', assetId: 'a1', cveId: `CVE-${i}`, packageName: 'p', severity: 'high', cvss, epss: '0.97530' })
    }
    const sorted = await db.select({ cvss: cveFindings.cvss }).from(cveFindings).orderBy(desc(cveFindings.cvss))
    assert.deepEqual(sorted.map((r) => r.cvss), ['10.0', '9.8', '7.5', '0.0'])
    const high = await db.select({ cvss: cveFindings.cvss }).from(cveFindings).where(gte(cveFindings.cvss, '7'))
    assert.equal(high.length, 3)
    const [one] = await db.select({ epss: cveFindings.epss }).from(cveFindings).limit(1)
    assert.equal(one!.epss, '0.97530')
  } finally { close() }
})
