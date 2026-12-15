import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { kgBind, kgQuery, NODE_DECODE } from './store'

test('kgQuery reuses ?1 and binds 150 keys as one JSON parameter', async () => {
  const t = testDb()
  const keys = Array.from({ length: 150 }, (_, i) => `k${i}`)
  for (const k of keys) t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, type, title) VALUES (?, 'platform', 'asset', 't')`).run(k)
  const seen: number[] = []
  const inner = t.d1
  const env = { DB: { ...inner, prepare: (s: string) => { const p = inner.prepare(s); return { ...p, bind: (...v: unknown[]) => { seen.push(v.length); return p.bind(...v) } } },
    batch: inner.batch.bind(inner), exec: inner.exec.bind(inner) } as unknown as D1Database }
  const q = kgQuery(env)
  const out = await q(`SELECT count(*) AS n FROM kg_nodes WHERE key IN (SELECT value FROM json_each(?1)) OR key = ?2`, [keys, 'x'])
  assert.equal(Number(out[0]!.n), 150)
  assert.deepEqual(seen, [2])
  t.close()
})

test('kgQuery decodes props to an object and updated_at to a Date, as the Neon driver did', async () => {
  const t = testDb()
  t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, type, title, props) VALUES ('a', 'platform', 'asset', 't', '{"x":1}')`).run()
  const q = kgQuery(testEnv(t))
  const [r] = await q(`SELECT key, props, updated_at FROM kg_nodes`, [], NODE_DECODE)
  assert.deepEqual(r!.props, { x: 1 })
  assert.ok(r!.updated_at instanceof Date && !Number.isNaN(r!.updated_at.getTime()))
  const [raw] = await q(`SELECT props FROM kg_nodes`)
  assert.equal(raw!.props, '{"x":1}')
  t.close()
})

test('kgQuery refuses a Date parameter', async () => {
  const t = testDb()
  const q = kgQuery(testEnv(t))
  await assert.rejects(() => q(`SELECT ?1 AS v`, [new Date()]), /kgQuery: Date parameter; pass toISOString\(\)/)
  t.close()
})

test('q.batch is atomic and counts every statement', async () => {
  const t = testDb()
  const q = kgQuery(testEnv(t))
  const ins = (key: string, vis: string) => ({ text: `INSERT INTO kg_nodes (key, visibility, type, title) VALUES (?1, ?2, 'asset', 't')`, params: [key, vis] })
  await assert.rejects(() => q.batch!([ins('ok', 'platform'), ins('bad', 'company')]))
  assert.equal((t.raw.prepare(`SELECT count(*) AS n FROM kg_nodes`).get() as { n: number }).n, 0)
  assert.equal(q.stats!.statements, 2)
  const res = await q.batch!([ins('a', 'platform'), { text: `SELECT key, props FROM kg_nodes WHERE key = ?1`, params: ['a'], decode: { props: 'json' } }])
  assert.deepEqual(res[1]![0]!.props, {})
  assert.equal(q.stats!.statements, 4)
  assert.ok(q.stats!.rowsWritten > 0)
  t.close()
})

test('kgBind turns booleans into 1/0 and arrays into JSON text', () => {
  assert.equal(kgBind(true), 1)
  assert.equal(kgBind(false), 0)
  assert.equal(kgBind(undefined), null)
  assert.equal(kgBind(['a', 1]), '["a",1]')
  assert.equal(kgBind({ a: 1 }), '{"a":1}')
  assert.equal(kgBind(null), null)
  assert.equal(kgBind('s'), 's')
  assert.throws(() => kgBind(new Date()), /Date parameter/)
})

test('q.batch([]) returns []', async () => {
  const t = testDb()
  const q = kgQuery(testEnv(t))
  assert.deepEqual(await q.batch!([]), [])
  assert.equal(q.stats!.statements, 0)
  t.close()
})
