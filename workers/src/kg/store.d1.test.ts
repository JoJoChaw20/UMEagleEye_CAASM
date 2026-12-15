// Graph writes on D1: node upsert, embeddings, edges by difference, deletes, performance windows. Postgres originals:
// jsonb_to_recordset upsert with `::vector`, delete-then-insert of edges, `= ANY($1::text[])`, UPDATE ... FROM jsonb_to_recordset.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedTenant } from '../db/testing/seed'
import { backfillEmbeddings, deleteNodes, deleteStatements, EMBEDDED_TYPES, edgesStatements, embedChanged, kgQuery, nodesStatements, replaceEdges, upsertNodes, vectorText } from './store'
import { HISTORY_DAYS, refreshPerf } from './perf'
import type { KgEdge, KgNode } from './extract'
import type { Env } from '../types'

const node = (key: string, over: Partial<KgNode> = {}): KgNode =>
  ({ key, tenantId: null, visibility: 'platform', roleGroup: 'analyst', type: 'cve', title: key, body: 'text', props: {}, ...over })
const vec = (seed = 0.1) => Array.from({ length: 768 }, (_, i) => seed + i / 7919)
const nodeRow = (t: ReturnType<typeof testDb>, key: string) =>
  t.raw.prepare(`SELECT * FROM kg_nodes WHERE key = ?`).get(key) as Record<string, unknown> | undefined
const edgeSet = (t: ReturnType<typeof testDb>) =>
  (t.raw.prepare(`SELECT from_key, to_key, relation, tenant_id FROM kg_edges ORDER BY 1, 2, 3`).all() as Array<Record<string, unknown>>)
    .map(r => `${r.from_key}>${r.to_key}:${r.relation}:${r.tenant_id ?? '-'}`)
const aiEnv = (t: ReturnType<typeof testDb>, texts: string[] = []) => testEnv(t, {
  AI: { run: async (_m: string, i: { text: string[] }) => { texts.push(...i.text); return { data: i.text.map(() => vec()) } } } as unknown as Env['AI'],
})

test('a node rewritten with the same text keeps its embedding; changed text without a vector clears it', async () => {
  const t = testDb()
  const q = kgQuery(testEnv(t))
  const v = new Map([['n1', vectorText(vec())]])
  await q.batch!(nodesStatements([node('n1', { body: 'one' })], v))
  const stored = nodeRow(t, 'n1')!.embedding
  assert.equal(typeof stored, 'string')
  await q.batch!(nodesStatements([node('n1', { body: 'one', props: { a: 1 } })], new Map()))
  assert.equal(nodeRow(t, 'n1')!.embedding, stored, 'same title and body: embedding kept')
  assert.equal(nodeRow(t, 'n1')!.props, '{"a":1}')
  await q.batch!(nodesStatements([node('n1', { body: 'two' })], new Map()))
  assert.equal(nodeRow(t, 'n1')!.embedding, null, 'changed text, no vector: cleared')
  t.close()
})

test('nodesStatements of 500 embedded nodes stays within D1 limits and writes all 500', async () => {
  const t = testDb()
  const q = kgQuery(testEnv(t))
  const nodes = Array.from({ length: 500 }, (_, i) => node(`cve:n${String(i).padStart(3, '0')}`, { props: { i } }))
  const stmts = nodesStatements(nodes, new Map(nodes.map(n => [n.key, vectorText(vec(Number(n.props.i) / 1000))])))
  assert.ok(stmts.length <= 15, `${stmts.length} statements`)
  for (const s of stmts) for (const p of s.params ?? []) assert.ok(Buffer.byteLength(String(p)) < 2_000_000)
  await q.batch!(stmts)   // the shim guard (opcodes, bytes, args) runs on every statement
  assert.equal((t.raw.prepare(`SELECT count(*) AS n FROM kg_nodes WHERE embedding IS NOT NULL`).get() as { n: number }).n, 500)
  assert.equal(JSON.parse(String(nodeRow(t, 'cve:n007')!.embedding)).length, 768)
  t.close()
})

test('a lone surrogate in a title is stored well-formed', async () => {
  const t = testDb()
  const q = kgQuery(testEnv(t))
  await q.batch!(nodesStatements([node('s1', { title: 'bad \ud800 end', body: 'b\udc00', props: { k: 'x\ud83d' } })], new Map()))
  const r = nodeRow(t, 's1')!
  assert.equal(r.title, 'bad \ufffd end')
  assert.equal(r.body, 'b\ufffd')
  assert.equal(r.props, '{"k":"x\ufffd"}')
  t.close()
})

test('kg_nodes_fts finds an upserted node by a body word, finds the new word after an update, and nothing after delete', async () => {
  const t = testDb()
  const q = kgQuery(testEnv(t))
  const hits = (w: string) => (t.raw.prepare(`SELECT n.key FROM kg_nodes_fts f JOIN kg_nodes n ON n.rowid = f.rowid WHERE kg_nodes_fts MATCH ?`).all(w) as unknown[]).length
  await upsertNodes(q, testEnv(t), [node('f1', { body: 'quokka sighting' })])
  assert.equal(hits('quokka'), 1)
  await upsertNodes(q, testEnv(t), [node('f1', { body: 'wombat sighting' })])
  assert.equal(hits('quokka'), 0)
  assert.equal(hits('wombat'), 1)
  await deleteNodes(q, ['f1'])
  assert.equal(hits('wombat'), 0)
  t.close()
})

test('embedChanged embeds only nodes whose title and body differ from the stored embedded text', async () => {
  const t = testDb()
  const texts: string[] = []
  const env = aiEnv(t, texts)
  const q = kgQuery(env)
  await q.batch!(nodesStatements([node('e1', { body: 'same' }), node('e2', { body: 'old' })], new Map([['e1', vectorText(vec())], ['e2', vectorText(vec())]])))
  const out = await embedChanged(q, env, [node('e1', { body: 'same' }), node('e2', { body: 'new' }), node('e3'), node('bulk', { type: 'software' })])
  assert.deepEqual(texts.sort(), ['e2\nnew', 'e3\ntext'])
  assert.deepEqual([...out.keys()].sort(), ['e2', 'e3'])
  assert.equal(JSON.parse(out.get('e2')!).length, 768)
  t.close()
})

test('backfillEmbeddings fills only EMBEDDED_TYPES nodes, oldest first, as JSON vector text', async () => {
  const t = testDb()
  const texts: string[] = []
  const env = aiEnv(t, texts)
  const q = kgQuery(env)
  const ins = t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, type, title, body, updated_at) VALUES (?, 'platform', ?, ?, 'b', ?)`)
  ins.run('c', 'cve', 'c', '2026-01-03T00:00:00.000Z')
  ins.run('a', 'cve', 'a', '2026-01-01T00:00:00.000Z')
  ins.run('b', 'cve', 'b', '2026-01-02T00:00:00.000Z')
  ins.run('sw', 'software', 'sw', '2026-01-01T00:00:00.000Z')
  assert.ok(EMBEDDED_TYPES.includes('cve') && !EMBEDDED_TYPES.includes('software'))
  assert.equal(await backfillEmbeddings(q, env, 2), 2)
  assert.deepEqual(texts, ['a\nb', 'b\nb'])
  assert.equal(JSON.parse(String(nodeRow(t, 'a')!.embedding)).length, 768)
  assert.equal(nodeRow(t, 'c')!.embedding, null)
  assert.equal(nodeRow(t, 'sw')!.embedding, null)
  assert.equal(await backfillEmbeddings(q, env), 1)
  assert.equal(await backfillEmbeddings(q, env), 0)
  t.close()
})

test('vectorText is a JSON array at float32 precision', () => {
  assert.equal(vectorText([0.1, 1 / 3, -2]), '[0.1,0.33333333,-2]')
})

// The old behaviour, as the reference: delete the owners' edges, insert the new set, ON CONFLICT DO NOTHING.
function deleteThenInsert(t: ReturnType<typeof testDb>, owners: string[], edges: KgEdge[]) {
  for (const o of owners) t.raw.prepare(`DELETE FROM kg_edges WHERE from_key = ?`).run(o)
  for (const e of edges) t.raw.prepare(`INSERT INTO kg_edges (from_key, to_key, relation, tenant_id) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`).run(e.from, e.to, e.relation, e.tenantId)
}

test('edges by difference leave the same edge set as delete-then-insert', async () => {
  const cases: Array<{ name: string; owners: string[]; edges: KgEdge[] }> = [
    { name: 'added, removed, unchanged', owners: ['o1', 'o2'], edges: [e('o1', 'x', 'R'), e('o1', 'new', 'R'), e('o2', 'y', 'R')] },
    { name: 'tenant change on a kept edge', owners: ['o1'], edges: [e('o1', 'x', 'R', 'T2'), e('o1', 'z', 'R', null)] },
    { name: 'non-owner edge is insert-only', owners: ['o1'], edges: [e('o1', 'x', 'R'), e('other', 'a', 'R'), e('other', 'q', 'R', 'T2')] },
    { name: 'owner with no new edges loses all', owners: ['o1', 'o2'], edges: [] },
    { name: 'a relation change', owners: ['o1'], edges: [e('o1', 'x', 'S')] },
    { name: 'duplicate edges', owners: ['o1'], edges: [e('o1', 'x', 'R'), e('o1', 'x', 'R')] },
  ]
  function e(from: string, to: string, relation: string, tenantId: string | null = null): KgEdge { return { from, to, relation, tenantId } }
  for (const c of cases) {
    const a = testDb(), b = testDb()
    for (const t of [a, b]) {
      await seedTenant(t.db, { tenantId: 'T1' }); await seedTenant(t.db, { tenantId: 'T2' })
      const seed = t.raw.prepare(`INSERT INTO kg_edges (from_key, to_key, relation, tenant_id) VALUES (?, ?, ?, ?)`)
      seed.run('o1', 'x', 'R', 'T1'); seed.run('o1', 'gone', 'R', null); seed.run('o2', 'y', 'R', null); seed.run('o2', 'old', 'R', 'T1')
      seed.run('other', 'a', 'R', 'T1')
    }
    await replaceEdges(kgQuery(testEnv(a)), c.owners, c.edges)
    deleteThenInsert(b, c.owners, c.edges)
    assert.deepEqual(edgeSet(a), edgeSet(b), c.name)
    a.close(); b.close()
  }
})

test('re-applying an unchanged edge set writes 0 rows', async () => {
  const t = testDb()
  const q = kgQuery(testEnv(t))
  const edges: KgEdge[] = [{ from: 'o1', to: 'a', relation: 'R', tenantId: null }, { from: 'o1', to: 'b', relation: 'R', tenantId: null }, { from: 'o2', to: 'c', relation: 'R', tenantId: null }]
  await replaceEdges(q, ['o1', 'o2'], edges)
  const total = () => (t.raw.prepare(`SELECT total_changes() AS n`).get() as { n: number }).n
  const before = total()
  await replaceEdges(q, ['o1', 'o2'], edges)
  assert.equal(total(), before)
  assert.equal(edgeSet(t).length, 3)
  t.close()
})

test('a 6,000-edge delta stays under 100 KB per statement and 400 KB per parameter', async () => {
  const t = testDb()
  const q = kgQuery(testEnv(t))
  const owners = Array.from({ length: 300 }, (_, i) => `event:${String(i).padStart(4, '0')}-0000-0000-0000-000000000000`)
  const edges: KgEdge[] = owners.flatMap(o => Array.from({ length: 20 }, (_, i) => ({ from: o, to: `cve:tenant-0000-0000:CVE-2024-${1000 + i}`, relation: 'ABOUT_CVE', tenantId: null })))
  const stmts = edgesStatements(owners, edges)
  for (const s of stmts) {
    assert.ok(Buffer.byteLength(s.text) < 100_000, 'statement text')
    for (const p of s.params ?? []) assert.ok(Buffer.byteLength(String(p)) < 400_000, 'parameter')
  }
  assert.ok(stmts.length <= 30, `${stmts.length} statements`)
  await q.batch!(stmts)
  assert.equal(edgeSet(t).length, 6000)
  const again = edgesStatements(owners, edges.slice(0, 5990))
  await q.batch!(again)
  assert.equal(edgeSet(t).length, 5990)
  t.close()
})

test('deleteStatements removes the nodes and their outgoing edges, two statements', async () => {
  const t = testDb()
  const q = kgQuery(testEnv(t))
  await q.batch!(nodesStatements([node('d1'), node('d2'), node('keep')], new Map()))
  await replaceEdges(q, ['d1', 'keep'], [{ from: 'd1', to: 'x', relation: 'R', tenantId: null }, { from: 'keep', to: 'x', relation: 'R', tenantId: null }])
  const stmts = deleteStatements(['d1', 'd2'])
  assert.equal(stmts.length, 2)
  assert.deepEqual(deleteStatements([]), [])
  await q.batch!(stmts)
  assert.equal(nodeRow(t, 'd1'), undefined)
  assert.ok(nodeRow(t, 'keep'))
  assert.deepEqual(edgeSet(t), ['keep>x:R:-'])
  t.close()
})

test('refreshPerf stores windows and removes those older than HISTORY_DAYS', async () => {
  const t = testDb()
  const env = testEnv(t, { CF_ACCOUNT_ID: 'a', CF_ANALYTICS_TOKEN: 'tok' })
  const q = kgQuery(env)
  const day = 86_400_000
  const startOf = (ms: number) => new Date(Math.floor(ms / 3_600_000) * 3_600_000).toISOString()
  const put = t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, type, title, props) VALUES (?, 'platform', 'performance_window', 'w', ?)`)
  const old = startOf(Date.now() - (HISTORY_DAYS + 3) * day), mid = startOf(Date.now() - (HISTORY_DAYS - 3) * day)
  put.run(`perf:window:${old}`, JSON.stringify({ start: old }))
  put.run(`perf:window:${mid}`, JSON.stringify({ start: mid }))
  const now = startOf(Date.now() - 2 * 3_600_000)
  const bucket = now.replace('T', ' ').slice(0, 19)
  const f = (async () => new Response(JSON.stringify({ data: [{ bucket, kind: 'req', name: '/api/v1/events', n: '10', errors: '0', total_ms: '1000', db_ms: '100', max_ms: 200 }] }), { status: 200 })) as unknown as typeof fetch
  assert.deepEqual(await refreshPerf(q, env, f), { ok: true, windows: 1 })
  const keys = (t.raw.prepare(`SELECT key FROM kg_nodes WHERE type = 'performance_window' ORDER BY key`).all() as Array<{ key: string }>).map(r => r.key)
  assert.deepEqual(keys, [`perf:window:${mid}`, `perf:window:${now}`].sort())
  assert.equal(JSON.parse(String(nodeRow(t, `perf:window:${now}`)!.props)).start, now)
  t.close()
})
