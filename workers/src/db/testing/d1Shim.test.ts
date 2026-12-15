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

// The engine limits below are D1's (workerd), measured on local miniflare 15 Dec 2026; node:sqlite has none of them.
test('an empty batch throws as on D1', async () => {
  const t = testDb()
  try {
    await assert.rejects(t.d1.batch([]), /D1_ERROR: No SQL statements detected\./)
  } finally { t.close() }
})

test('a statement whose program passes the opcode cap is refused; a smaller one runs', async () => {
  const t = testDb()
  try {
    // ~4 opcodes a WHEN: 100 -> ~400 opcodes, 3000 -> ~12,000 (still under D1's 100 KB statement size)
    const caseN = (n: number) => `SELECT CASE abs(random()) % ${n} ${Array.from({ length: n }, (_, i) => `WHEN ${i} THEN ${i}`).join(' ')} END AS x`
    assert.equal((await t.d1.prepare(caseN(100)).all()).results.length, 1)
    await assert.rejects(t.d1.prepare(caseN(3000)).all(), /D1 limit: statement compiles to \d+ VDBE opcodes/)
    await assert.rejects(t.d1.batch([t.d1.prepare('SELECT 1'), t.d1.prepare(caseN(3000))]), /VDBE opcodes/)
  } finally { t.close() }
})

test('LIKE and GLOB refuse a pattern over 50 bytes, bound or built in SQL, as D1 does', async () => {
  const t = testDb()
  const one = async (q: string, ...b: unknown[]) => (await t.d1.prepare(q).bind(...b).first<{ m: unknown }>())!.m
  try {
    assert.equal(await one(`SELECT 'abc' LIKE ? AS m`, '%' + 'a'.repeat(48) + '%'), 0)                    // 50 bytes
    await assert.rejects(one(`SELECT 'abc' LIKE ? AS m`, '%' + 'a'.repeat(49) + '%'), /LIKE or GLOB pattern too complex/)
    await assert.rejects(one(`SELECT 'abc' LIKE ? ESCAPE '\\' AS m`, '%' + 'a'.repeat(49) + '%'), /LIKE or GLOB pattern too complex/)
    await assert.rejects(one(`SELECT 'abc' LIKE '%' || ? || '%' AS m`, 'a'.repeat(58)), /LIKE or GLOB pattern too complex/)
    await assert.rejects(one(`SELECT 'abc' GLOB ? AS m`, '*' + 'a'.repeat(58) + '*'), /LIKE or GLOB pattern too complex/)
    await assert.rejects(one(`SELECT 'abc' LIKE ? AS m`, 'é'.repeat(26)), /LIKE or GLOB pattern too complex/)    // 52 bytes, 26 characters
    // a pattern the rows never reach is not checked
    assert.equal(await one(`SELECT count(*) AS m FROM tenants WHERE name LIKE ?`, 'x'.repeat(80)), 0)
  } finally { t.close() }
})

test('LIKE and GLOB keep SQLite\'s own semantics under the length check', async () => {
  const t = testDb()
  const one = async (q: string, ...b: unknown[]) => (await t.d1.prepare(q).bind(...b).first<{ m: unknown }>())!.m
  try {
    assert.equal(await one(`SELECT 'ABC' LIKE 'a%' AS m`), 1)
    assert.equal(await one(`SELECT 'a_c' LIKE 'a\\_c' ESCAPE '\\' AS m`), 1)
    assert.equal(await one(`SELECT 'abc' LIKE 'a\\_c' ESCAPE '\\' AS m`), 0)
    assert.equal(await one(`SELECT 'abc' LIKE 'a_c' AS m`), 1)
    assert.equal(await one(`SELECT NULL LIKE 'a' AS m`), null)
    assert.equal(await one(`SELECT 'a' LIKE NULL AS m`), null)
    assert.equal(await one(`SELECT 15 LIKE '1%' AS m`), 1)
    assert.equal(await one(`SELECT 1.5 LIKE '1.5' AS m`), 1)
    assert.equal(await one(`SELECT 'É' LIKE 'é' AS m`), 0)                                             // ASCII-only folding
    assert.equal(await one(`SELECT typeof('a' LIKE 'a') AS m`), 'integer')
    assert.equal(await one(`SELECT 'ABC' GLOB 'a*' AS m`), 0)
    assert.equal(await one(`SELECT 'abc' GLOB 'a[b]?' AS m`), 1)
    assert.equal(await one(`SELECT 'abc' NOT LIKE 'x%' AS m`), 1)
    await assert.rejects(one(`SELECT 'a' LIKE 'a' ESCAPE 'ab' AS m`), /ESCAPE expression must be a single character/)
  } finally { t.close() }
})

test('first(column) on a missing column throws, RETURNING reports its changes, exec counts its statements', async () => {
  const t = testDb()
  try {
    await assert.rejects(t.d1.prepare('SELECT 1 AS a').first('b'), /D1_COLUMN_NOTFOUND: Column not found \(b\)/)
    assert.equal(await t.d1.prepare('SELECT NULL AS a').first('a'), null)
    await t.d1.prepare(`INSERT INTO tenants (tenant_id, name, slug) VALUES (?, 'One', 'one')`).bind(T1).run()
    const r = await t.d1.prepare(`UPDATE tenants SET name = 'Uno' WHERE tenant_id = ? RETURNING name`).bind(T1).run()
    assert.equal(r.meta.changes, 1)
    const a = await t.d1.prepare(`UPDATE tenants SET name = 'Eins' WHERE tenant_id = ? RETURNING name`).bind(T1).all()
    assert.equal(a.meta.changes, 1)
    assert.equal((await t.d1.prepare('SELECT name FROM tenants').all()).meta.changes, 0)
    const before = t.stats.statements
    assert.equal((await t.d1.exec(`UPDATE tenants SET name = 'A';\nUPDATE tenants SET name = 'B';`)).count, 2)
    assert.equal(t.stats.statements, before + 2)
    await assert.rejects(t.d1.exec('BEGIN'), /D1 limit: transaction statements/)
  } finally { t.close() }
})

// Cloudflare documents 32 arguments per SQL function on D1 (local workerd accepts 100, so this is checked from the SQL text).
test('a variadic function call with more than 32 arguments is refused; 32 run', async () => {
  const t = testDb()
  const args = (n: number) => Array.from({ length: n }, (_, i) => (i % 2 ? `'v,${i}'` : `'k(${i}'`)).join(', ')
  try {
    assert.equal(Object.keys(JSON.parse((await t.d1.prepare(`SELECT json_object(${args(32)}) AS j`).first<{ j: string }>())!.j)).length, 16)
    await assert.rejects(t.d1.prepare(`SELECT json_object(${args(34)}) AS j`).all(), /D1 limit: json_object called with 34 arguments \(max 32\)/)
    await assert.rejects(t.d1.prepare(`SELECT json_array(1, json_object(${args(34)})) AS j`).all(), /json_object called with 34 arguments/)
    await assert.rejects(t.d1.prepare(`SELECT COALESCE(${Array(33).fill('NULL').join(',')}) AS j`).all(), /COALESCE called with 33 arguments/)
    // commas inside strings, nested calls and a 40-column insert's column list are not a function's arguments
    assert.equal((await t.d1.prepare(`SELECT json_array(${args(16)}, json_array(${args(16)}), 'a,b,c,(') AS j`).all()).results.length, 1)
    await t.d1.prepare(`SELECT 1 AS x FROM tenants WHERE name IN (${Array.from({ length: 40 }, (_, i) => `'n${i}'`).join(', ')})`).all()
  } finally { t.close() }
})

test('a bound string or blob over 2,000,000 bytes is refused as SQLITE_TOOBIG, counted in bytes; 2,000,000 runs', async () => {
  const t = testDb()
  const one = async (q: string, ...b: unknown[]) => (await t.d1.prepare(q).bind(...b).first<{ m: unknown }>())!.m
  try {
    assert.equal(await one('SELECT length(?) AS m', 'x'.repeat(2_000_000)), 2_000_000)
    await assert.rejects(one('SELECT length(?) AS m', 'x'.repeat(2_000_001)), /SQLITE_TOOBIG/)
    await assert.rejects(one('SELECT length(?) AS m', '日'.repeat(700_000)), /SQLITE_TOOBIG/)     // 700,000 characters, 2.1 MB
    await assert.rejects(one('SELECT length(?) AS m', new Uint8Array(2_000_001)), /SQLITE_TOOBIG/)
  } finally { t.close() }
})

test('a row of assets over 2,000,000 bytes in all is refused on INSERT and on UPDATE growth, and the write is undone', async () => {
  const t = testDb()
  const n = () => (t.raw.prepare('SELECT count(*) AS n FROM assets').get() as { n: number }).n
  try {
    await t.db.insert(tenants).values({ tenantId: T1, name: 'One', slug: 'one' })
    const ins = (id: string, a: string, b: string) => t.d1.prepare('INSERT INTO assets (asset_id, tenant_id, endpoint_inventory, network_device) VALUES (?, ?, ?, ?)').bind(id, T1, a, b).run()
    await assert.rejects(ins('big', 'x'.repeat(1_200_000), 'y'.repeat(1_200_000)), /SQLITE_TOOBIG/)
    assert.equal(n(), 0)
    await ins('a1', 'x'.repeat(900_000), 'y'.repeat(900_000))
    await assert.rejects(t.d1.prepare('UPDATE assets SET baseline_state = ? WHERE asset_id = ?').bind('z'.repeat(400_000), 'a1').run(), /SQLITE_TOOBIG/)
    assert.equal((t.raw.prepare('SELECT baseline_state AS b FROM assets').get() as { b: string | null }).b, null)
  } finally { t.close() }
})

test('bindArgs: pure ?N and pure ? unchanged, mixing throws, quoted and commented ? ignored', async () => {
  const { bindArgs } = await import('./d1Shim')
  assert.deepEqual(bindArgs('SELECT ?, ?', [1, 2]), [1, 2])
  assert.deepEqual(bindArgs('SELECT ?2, ?1, ?1', [1, 2]), [{ '?1': 1, '?2': 2 }])
  assert.throws(() => bindArgs('SELECT ?1 a, ? b', [1, 2]), /mixes bare \? and \?N/)
  assert.deepEqual(bindArgs(`SELECT '?1', "a?1", \`b?2\`, ? -- ?3\n/* ?4 */`, [1]), [1])
  assert.deepEqual(bindArgs(`SELECT ?1 -- ? here\n, ?1`, [1]), [{ '?1': 1 }])
})
