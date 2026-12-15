import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../testing/sqliteDb'
import { kgQuery, nodesStatements, edgesStatements, type Stmt } from '../../kg/store'
import { testEnv } from '../testing/appEnv'
import type { KgEdge, KgNode } from '../../kg/extract'
import { renderStatement, MAX_RENDERED_BYTES } from './sqlRender'
import { systemWriteStatements } from './systemWrite'

const node = (key: string, over: Partial<KgNode> = {}): KgNode =>
  ({ key, tenantId: null, visibility: 'platform', roleGroup: 'analyst', type: 'file', title: key, body: 'text', props: {}, ...over })

test('renderStatement inlines strings, numbers, NULL and JSON safely', () => {
  const s: Stmt = { text: 'SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?1', params: ["O'Brien", 5, null, [1, 'a'], { k: "it's" }, 'x', 'y', 'z', 'w', 'ten'] }
  assert.equal(renderStatement(s), `SELECT 'O''Brien', 5, NULL, '[1,"a"]', '{"k":"it''s"}', 'x', 'y', 'z', 'w', 'ten', 'O''Brien'`)
})

test('renderStatement does not re-read a placeholder inside an inserted value or a SQL literal', () => {
  const out = renderStatement({ text: `SELECT ?1, '?2', ?2`, params: ['has ?2 inside', 'b'] })
  assert.equal(out, `SELECT 'has ?2 inside', '?2', 'b'`)
})

test('renderStatement refuses a missing parameter, a bare ? and a non-finite number', () => {
  assert.throws(() => renderStatement({ text: 'SELECT ?2', params: ['a'] }))
  assert.throws(() => renderStatement({ text: 'SELECT ?', params: ['a'] }))
  assert.throws(() => renderStatement({ text: 'SELECT ?1', params: [Infinity] }))
})

test('renderStatement refuses a statement over 100,000 bytes', () => {
  assert.equal(MAX_RENDERED_BYTES, 100_000)
  assert.throws(() => renderStatement({ text: 'SELECT ?1', params: ['x'.repeat(100_000)] }), /100,?000/)
  assert.doesNotThrow(() => renderStatement({ text: 'SELECT ?1', params: ['x'.repeat(90_000)] }))
})

test('rendered statements applied to testDb leave the same tables as the bound statements', async () => {
  const nodes = [node("o'brien", { body: 'why ?1 and ?2; -- \\ "q" é' , props: { a: "it's", n: [1, 2] } }), node('b', { tenantId: null }), node('c')]
  const edges: KgEdge[] = [{ from: "o'brien", to: 'b', relation: 'IMPORTS', tenantId: null }, { from: 'b', to: 'c', relation: 'IMPORTS', tenantId: null }]
  const stmts = [...nodesStatements(nodes, new Map()), ...edgesStatements(nodes.map(n => n.key), edges)]
  const bound = testDb()
  await kgQuery(testEnv(bound)).batch!(stmts)
  const rendered = testDb()
  for (const s of stmts) rendered.raw.exec(renderStatement(s) + ';')
  const dump = (t: ReturnType<typeof testDb>) => ({
    nodes: t.raw.prepare(`SELECT key, tenant_id, visibility, role_group, type, title, body, props, source_ref, embedding FROM kg_nodes ORDER BY key`).all(),
    edges: t.raw.prepare(`SELECT * FROM kg_edges ORDER BY 1,2,3`).all(),
  })
  assert.deepEqual(dump(rendered), dump(bound))
  assert.equal(dump(bound).nodes.length, 3)
  assert.equal(dump(bound).edges.length, 2)
  bound.close(); rendered.close()
})

test('a 5,000-node system graph renders to statements each under 100 KB', () => {
  const nodes = Array.from({ length: 5000 }, (_, i) => node(`system:file:f${i}`, { body: `it's body ${i} `.repeat(30), props: { path: `p/${i}`, q: "a'b" } }))
  const edgesFrom = new Map<string, KgEdge[]>(nodes.map((n, i) => [n.key, [{ from: n.key, to: nodes[(i + 1) % nodes.length]!.key, relation: 'IMPORTS', tenantId: null }]]))
  const stale = Array.from({ length: 3000 }, (_, i) => `system:file:gone${i}`)
  const sql = systemWriteStatements(nodes, edgesFrom, stale)
  assert.ok(sql.length > 5)
  for (const s of sql) assert.ok(Buffer.byteLength(s) <= 100_000)
  // and they really apply
  const t = testDb()
  for (const s of sql) t.raw.exec(s + ';')
  assert.equal((t.raw.prepare(`SELECT count(*) n FROM kg_nodes`).get() as { n: number }).n, 5000)
  assert.equal((t.raw.prepare(`SELECT count(*) n FROM kg_edges`).get() as { n: number }).n, 5000)
  t.close()
})

test('stale deletes touch only system: keys', () => {
  const t = testDb()
  t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, type, title, body) VALUES ('system:file:old','platform','file','t','b'), ('other:keep','platform','file','t','b')`).run()
  t.raw.prepare(`INSERT INTO kg_edges (from_key, to_key, relation) VALUES ('system:file:old','other:keep','X'), ('other:keep','system:file:old','Y')`).run()
  for (const s of systemWriteStatements([], new Map(), ['system:file:old', 'other:keep'])) t.raw.exec(s + ';')
  assert.deepEqual((t.raw.prepare(`SELECT key FROM kg_nodes`).all() as Array<{ key: string }>).map(r => r.key), ['other:keep'])
  assert.deepEqual((t.raw.prepare(`SELECT from_key FROM kg_edges`).all() as Array<{ from_key: string }>).map(r => r.from_key), ['other:keep'])
  t.close()
})

test('renderStatement wraps negative numbers in parentheses so "x-?1" cannot become a comment', () => {
  assert.equal(renderStatement({ text: 'SELECT 1-?1, ?2', params: [-5, 3] }), 'SELECT 1-(-5), 3')
})
