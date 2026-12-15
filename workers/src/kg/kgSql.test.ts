import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { inList, pgText, propsHas } from './kgSql'

function seed(t: ReturnType<typeof testDb>, rows: [string, string][]) {
  for (const [key, props] of rows) {
    t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, type, title, props) VALUES (?, 'platform', 'asset', 't', ?)`).run(key, props)
  }
}

async function keys(t: ReturnType<typeof testDb>, where: string, params: unknown[]): Promise<string[]> {
  const r = await t.d1.prepare(`SELECT n.key FROM kg_nodes n WHERE ${where} ORDER BY n.key`).bind(...params).all<{ key: string }>()
  return r.results.map((x) => x.key)
}

test('propsHas matches like jsonb @> for booleans, strings and numbers', async () => {
  const t = testDb()
  seed(t, [['a', '{"inService":false}'], ['b', '{"inService":0}'], ['c', '{"inService":"false"}'],
    ['d', '{"n":5}'], ['e', '{"n":"5"}'], ['f', '{"severity":"high"}'], ['g', '{"inService":true}']])
  let p: unknown[] = []
  assert.deepEqual(await keys(t, propsHas('n', { inService: false }, p), p), ['a'])
  p = []
  assert.deepEqual(await keys(t, propsHas('n', { inService: true }, p), p), ['g'])
  p = []
  assert.deepEqual(await keys(t, propsHas('n', { n: 5 }, p), p), ['d'])
  p = []
  assert.deepEqual(await keys(t, propsHas('n', { severity: 'high' }, p), p), ['f'])
  p = []
  assert.equal(propsHas('n', {}, p), '1')
  assert.deepEqual(p, [])
  t.close()
})

test('pgText gives Postgres ->> text', () => {
  const t = testDb()
  const cases: [string, string | null][] = [['{"f":true}', 'true'], ['{"f":false}', 'false'], ['{"f":5}', '5'], ['{"f":null}', null], ['{}', null], ['{"f":"x"}', 'x']]
  for (const [props, want] of cases) {
    const r = t.raw.prepare(`SELECT ${pgText('a', 'f')} AS v FROM (SELECT ? AS props) a`).get(props) as { v: string | null }
    assert.equal(r.v, want, props)
  }
  t.close()
})

test('propsHas refuses an unsafe key', () => {
  assert.throws(() => propsHas('n', { 'a.b': 1 }, []))
  assert.throws(() => propsHas('n', { "a'b": 1 }, []))
})

test('inList reads a JSON parameter', () => {
  assert.equal(inList('x', 2), 'x IN (SELECT value FROM json_each(?2))')
})

test('propsHas refuses null, object and array values', () => {
  for (const v of [null, { a: 1 }, [1]]) assert.throws(() => propsHas('n', { k: v as never }, []), /unsupported value/)
})
