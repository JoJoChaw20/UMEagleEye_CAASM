// Keyword search (FTS5), exact lookups, links and counts on D1. Postgres originals: to_tsquery('simple', ...) with ts_rank,
// `= ANY($n::uuid[])`, `props @> $2::jsonb`, `props ->> 'k'`, `count(*)::int`. Every query is run against nodes of two companies plus
// all_staff and platform nodes, and a company must never see another company's node.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedTenant } from '../db/testing/seed'
import { fakeVectorize } from '../db/testing/fakeVectorize'
import { pushVectors } from './vectors'
import { kgQuery } from './store'
import type { Access } from './access'
import { accessSql } from './access'
import { TENANT_RULES, TENANT_TYPES } from './typeAccess'
import { countNodes, followLinks, ftsQuery, getNode, keywordWords, lookupGraphIdentity, searchGraphDetailed, type CountResult } from './retrieve'
import type { Env } from '../types'

type T = ReturnType<typeof testDb>
interface N { key: string; tenant: string | null; vis?: 'company' | 'all_staff' | 'platform'; type?: string; title?: string; body?: string; props?: Record<string, unknown>; role?: 'all' | 'analyst' }
const node = (t: T, n: N) => t.raw.prepare(`INSERT INTO kg_nodes (key, tenant_id, visibility, role_group, type, title, body, props) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
  .run(n.key, n.tenant, n.vis ?? (n.tenant ? 'company' : 'all_staff'), n.role ?? 'analyst', n.type ?? 'asset', n.title ?? n.key, n.body ?? '', JSON.stringify(n.props ?? {}))
const edge = (t: T, from: string, to: string, tenant: string | null, relation = 'REL') =>
  t.raw.prepare(`INSERT INTO kg_edges (from_key, to_key, relation, tenant_id) VALUES (?, ?, ?, ?)`).run(from, to, relation, tenant)
const access = (tenantId: string | null, extra: Partial<Access> = {}): Access => ({ tenantId, platform: false, analyst: true, none: false, types: TENANT_TYPES, rules: TENANT_RULES, ...extra })
const noAi = {} as Env
const kw = async (t: T, a: Access, text: string, types?: string[]) =>
  (await searchGraphDetailed(kgQuery(testEnv(t)), noAi, a, text, { mode: 'keyword', types })).results.map(r => r.key).sort()

async function world() {
  const t = testDb()
  const A = await seedTenant(t.db)
  const B = await seedTenant(t.db)
  return { t, A, B }
}

test('keyword search finds a node by a body word within the caller\'s company and never another company\'s', async () => {
  const { t, A, B } = await world()
  node(t, { key: 'asset:a1', tenant: A, body: 'Runs the zebra gateway' })
  node(t, { key: 'asset:b1', tenant: B, body: 'Runs the zebra gateway' })
  node(t, { key: 'doc:shared', tenant: null, vis: 'all_staff', type: 'doc', body: 'zebra handbook' })
  node(t, { key: 'doc:platform', tenant: null, vis: 'platform', type: 'doc', body: 'zebra internals' })
  node(t, { key: 'asset:a-owner', tenant: A, role: 'all', body: 'zebra for owners' })
  node(t, { key: 'breach:a1', tenant: A, type: 'breach', body: 'zebra breach' })
  assert.deepEqual(await kw(t, access(A), 'zebra'), ['asset:a-owner', 'asset:a1', 'doc:shared'])
  assert.deepEqual(await kw(t, access(B), 'zebra'), ['asset:b1', 'doc:shared'])
  assert.deepEqual(await kw(t, access(A, { types: ['posture', 'status'] }), 'zebra'), ['doc:shared'], 'a status-only role: no asset, whatever its role group; the shared doc is for everyone')
  assert.deepEqual(await kw(t, access(null, { platform: true }), 'zebra'), ['doc:platform', 'doc:shared'])
  assert.deepEqual(await kw(t, access(A, { breach: true }), 'zebra'), ['asset:a-owner', 'asset:a1', 'breach:a1', 'doc:shared'])
  assert.deepEqual(await kw(t, access(A), 'zebra', ['doc']), ['doc:shared'], 'type filter')
  assert.deepEqual(await kw(t, access(null, { none: true }), 'zebra'), [])
  t.close()
})

test('hostile keyword input never errors', async () => {
  const { t, A } = await world()
  node(t, { key: 'asset:a1', tenant: A, title: 'foo bar', body: 'something about OR and NEAR title x' })
  for (const text of ['foo"bar', '-', 'OR', '*', 'NEAR(a b)', 'title:x', '^x', 'a AND', '"', "'", '\\', '()', 'x*', '----', '__init__', 'é', '10.0.0.1', '/api/v1/assets', 'CVE-2024-1234']) {
    const r = await searchGraphDetailed(kgQuery(testEnv(t)), noAi, access(A), text, { mode: 'keyword' })
    assert.ok(['ok', 'empty', 'skipped'].includes(r.branches.keyword), `${text}: ${r.branches.keyword}`)
  }
  // The words that are FTS5 syntax are searched as plain words.
  assert.deepEqual(await kw(t, access(A), 'NEAR(a b)'), ['asset:a1'])
  assert.deepEqual(await kw(t, access(A), 'title:x'), ['asset:a1'])
  assert.equal(ftsQuery('foo"bar'), '"foo" OR "bar"')
  assert.equal(ftsQuery('-'), null)
  assert.equal(ftsQuery('----'), null)
  assert.equal(ftsQuery('the and'), null)
  assert.deepEqual(keywordWords(Array.from({ length: 40 }, (_, i) => `word${i}`).join(' ')).length, 24)
  t.close()
})

test('an IP, a URL path and a CVE id match as whole phrases', async () => {
  const { t, A } = await world()
  node(t, { key: 'asset:ip1', tenant: A, body: 'address 10.0.0.1 lan' })
  node(t, { key: 'asset:ip10', tenant: A, body: 'address 10.0.0.10 lan' })
  node(t, { key: 'route:assets', tenant: A, type: 'advisory', title: 'GET /api/v1/assets', body: 'lists assets' })
  node(t, { key: 'route:other', tenant: A, type: 'route', title: 'GET /api/v1/events', body: 'lists events' })
  node(t, { key: 'cve:1', tenant: A, type: 'cve', title: 'CVE-2024-1234', body: 'bug' })
  node(t, { key: 'cve:2', tenant: A, type: 'cve', title: 'CVE-2024-12345', body: 'other bug' })
  assert.deepEqual(await kw(t, access(A), '10.0.0.1'), ['asset:ip1'])
  assert.deepEqual(await kw(t, access(A), '10.0.0.10'), ['asset:ip10'])
  const path = (await searchGraphDetailed(kgQuery(testEnv(t)), noAi, access(A), 'Which page calls /api/v1/assets?', { mode: 'keyword' })).results.map(r => r.key)
  assert.equal(path[0], 'route:assets', 'the whole path ranks first; its parts also match, as before')
  assert.deepEqual(await kw(t, access(A), 'CVE-2024-1234'), ['cve:1'])
  t.close()
})

test('words match without stemming in English and Malay, as the simple configuration did', async () => {
  const { t, A } = await world()
  node(t, { key: 'asset:en', tenant: A, body: 'the server room' })
  node(t, { key: 'asset:ms', tenant: A, body: 'pelayan web utama' })
  assert.deepEqual(await kw(t, access(A), 'servers'), [])
  assert.deepEqual(await kw(t, access(A), 'server'), ['asset:en'])
  assert.deepEqual(await kw(t, access(A), 'pelayan'), ['asset:ms'])
  assert.deepEqual(await kw(t, access(A), 'pelayanan'), [])
  t.close()
})

test('case folds and accents stay', async () => {
  const { t, A } = await world()
  node(t, { key: 'asset:fr', tenant: A, body: 'école primaire' })
  assert.deepEqual(await kw(t, access(A), 'ÉCOLE'), ['asset:fr'])
  assert.deepEqual(await kw(t, access(A), 'ecole'), [])
  t.close()
})

test('bm25 order: the word in title and body ranks above one mention in a long body', async () => {
  const { t, A } = await world()
  node(t, { key: 'asset:long', tenant: A, title: 'inventory', body: `${'filler text '.repeat(80)} quokka ${'more filler '.repeat(80)}` })
  node(t, { key: 'asset:short', tenant: A, title: 'quokka', body: 'quokka host' })
  const r = await searchGraphDetailed(kgQuery(testEnv(t)), noAi, access(A), 'quokka', { mode: 'keyword' })
  assert.deepEqual(r.results.map(x => x.key), ['asset:short', 'asset:long'])
  assert.equal(typeof r.results[0]!.props, 'object', 'props decoded to an object')
  t.close()
})

test('exact lookups on D1', async () => {
  const { t, A, B } = await world()
  const U = '33333333-3333-4333-8333-333333333333'
  node(t, { key: 'asset:h1', tenant: A, props: { hostname: 'Web-01.Example', ip: '10.1.1.1' } })
  node(t, { key: 'asset:hB', tenant: B, props: { hostname: 'web-01.example', ip: '10.1.1.1' } })
  node(t, { key: 'cve:x', tenant: null, vis: 'all_staff', type: 'cve', props: { cve: 'CVE-2026-12345' } })
  node(t, { key: `asset:${U}`, tenant: A })
  node(t, { key: `event:${U}`, tenant: A, type: 'event' })
  node(t, { key: `advisory:${U}`, tenant: B, type: 'advisory' })
  const q = kgQuery(testEnv(t))
  const host = await lookupGraphIdentity(q, access(A), 'WEB-01.example')
  assert.deepEqual([host.status, host.kind, host.results.map(r => r.key)], ['ok', 'hostname', ['asset:h1']])
  const hostB = await lookupGraphIdentity(q, access(B), 'web-01.example')
  assert.deepEqual(hostB.results.map(r => r.key), ['asset:hB'])
  assert.deepEqual((await lookupGraphIdentity(q, access(A), '10.1.1.1')).results.map(r => r.key), ['asset:h1'])
  assert.deepEqual((await lookupGraphIdentity(q, access(A), 'cve-2026-12345')).results.map(r => r.key), ['cve:x'])
  assert.equal((await lookupGraphIdentity(q, access(A), 'asset:h1')).status, 'unsupported', 'record form needs a uuid')
  const rec = await lookupGraphIdentity(q, access(A), `ASSET:${U}`)
  assert.deepEqual([rec.status, rec.kind, rec.results.map(r => r.key)], ['ok', 'record', [`asset:${U}`]])
  assert.equal((await lookupGraphIdentity(q, access(B), `asset:${U}`)).status, 'no_match', 'another company\'s record')
  const bare = await lookupGraphIdentity(q, access(A), U)
  assert.equal(bare.status, 'ambiguous', 'asset and event match; the advisory is company B\'s')
  assert.deepEqual(bare.results.map(r => r.key), [`asset:${U}`, `event:${U}`])
  assert.deepEqual((await lookupGraphIdentity(q, access(A), U, { types: ['event'] })).results.map(r => r.key), [`event:${U}`])
  assert.equal((await lookupGraphIdentity(q, access(A), U, { limit: 1 })).results.length, 1)
  assert.equal((await lookupGraphIdentity(q, access(null, { none: true }), 'web-01.example')).status, 'no_match')
  t.close()
})

test('getNode and followLinks never cross a company boundary', async () => {
  const { t, A, B } = await world()
  node(t, { key: 'a:0', tenant: A, body: 'root' })
  node(t, { key: 'a:1', tenant: A })
  node(t, { key: 'a:2', tenant: A })
  node(t, { key: 'a:3', tenant: A })
  node(t, { key: 'b:1', tenant: B })
  node(t, { key: 'shared:1', tenant: null, vis: 'all_staff' })
  node(t, { key: 'plat:1', tenant: null, vis: 'platform' })
  edge(t, 'a:0', 'a:1', A)
  edge(t, 'a:2', 'a:1', A)
  edge(t, 'a:2', 'a:3', A)
  edge(t, 'a:0', 'b:1', A)
  edge(t, 'a:0', 'shared:1', A)
  edge(t, 'a:0', 'plat:1', A)
  const q = kgQuery(testEnv(t))
  assert.equal((await getNode(q, access(A), 'a:0'))?.key, 'a:0')
  assert.equal(await getNode(q, access(B), 'a:0'), null)
  assert.equal(await getNode(q, access(A), 'b:1'), null)
  assert.equal(await getNode(q, access(A), 'plat:1'), null)
  assert.equal((await getNode(q, access(null, { platform: true }), 'plat:1'))?.key, 'plat:1')
  assert.equal(await getNode(q, access(null, { none: true }), 'a:0'), null)
  const one = await followLinks(q, access(A), 'a:0', 1)
  assert.deepEqual(one.map(l => l.node.key).sort(), ['a:1', 'shared:1'])
  const two = await followLinks(q, access(A), 'a:0', 2)
  assert.deepEqual(two.map(l => l.node.key).sort(), ['a:1', 'a:2', 'shared:1'].sort(), 'a:3 is three steps away')
  assert.deepEqual((await followLinks(q, access(A), 'a:0', 5)).map(l => l.node.key).sort(), ['a:1', 'a:2', 'shared:1'].sort(), 'depth is capped at 2')
  assert.equal((await followLinks(q, access(A), 'a:0', 2, 2)).length, 2, 'budget')
  assert.deepEqual(await followLinks(q, access(B), 'a:0', 2), [])
  assert.deepEqual((await followLinks(q, access(null, { platform: true }), 'plat:1', 1)).map(l => l.node.key), [], 'company edges are reachable only through nodes the viewer can see')
  t.close()
})

test('countNodes on D1 equals the hand count', async () => {
  const { t, A, B } = await world()
  node(t, { key: 'asset:1', tenant: A, title: 'bravo', props: { inService: true, criticality: 5, open: true } })
  node(t, { key: 'asset:2', tenant: A, title: 'alpha', props: { inService: false, criticality: 5 } })
  node(t, { key: 'asset:3', tenant: A, title: 'charlie', props: { criticality: 3, open: false } })
  node(t, { key: 'asset:4', tenant: B, title: 'delta', props: { criticality: 5 } })
  node(t, { key: 'asset:5', tenant: null, vis: 'all_staff', title: 'echo', props: { criticality: 5 } })
  node(t, { key: 'event:1', tenant: A, type: 'event', title: 'e1', props: { open: true } })
  const q = kgQuery(testEnv(t))
  const all = await countNodes(q, access(A), { type: 'asset' })
  assert.ok(!('error' in all))
  assert.deepEqual([all.total, all.items.map(i => i.title)], [3, ['bravo', 'charlie', 'echo']], 'out of service excluded; ordered by title; B excluded')
  const incl = await countNodes(q, access(A), { type: 'asset', where: { inService: false } })
  assert.ok(!('error' in incl))
  assert.deepEqual([incl.total, incl.items.map(i => i.key)], [1, ['asset:2']])
  const crit = await countNodes(q, access(A), { type: 'asset', where: { criticality: 5 }, list: false })
  assert.ok(!('error' in crit))
  assert.deepEqual([crit.total, crit.items.length], [2, 0])
  const typed = await countNodes(q, access(A), { type: 'asset', where: { criticality: '5' }, list: false })
  assert.ok(!('error' in typed))
  assert.equal(typed.total, 0, 'a string 5 does not match a number 5, as jsonb containment')
  const bool = await countNodes(q, access(A), { type: 'event', where: { open: true } })
  assert.ok(!('error' in bool))
  assert.equal(bool.total, 1)
  const bCount = await countNodes(q, access(B), { type: 'asset' })
  assert.ok(!('error' in bCount))
  assert.deepEqual([bCount.total, bCount.items.map(i => i.key)], [2, ['asset:4', 'asset:5']])
  const grouped = await countNodes(q, access(A), { type: 'asset', where: { inService: true }, groupBy: 'open' })
  assert.ok(!('error' in grouped))
  assert.deepEqual(grouped.groups, [{ value: 'true', count: 1 }])
  const byOpen = await countNodes(q, access(A), { type: 'asset', groupBy: 'open' })
  assert.ok(!('error' in byOpen))
  assert.deepEqual(byOpen.groups!.map(g => `${g.value}:${g.count}`).sort(), ['false:1', 'null:1', 'true:1'])
  const byCrit = await countNodes(q, access(A), { type: 'asset', groupBy: 'criticality' })
  assert.ok(!('error' in byCrit))
  assert.deepEqual(byCrit.groups![0], { value: '5', count: 2 })
  assert.deepEqual(await countNodes(q, access(A), { type: 'asset', where: { x: null as never } }), { error: 'Invalid filter value.' })
  assert.deepEqual(await countNodes(q, access(A), { type: 'asset', groupBy: "x'y" }), { error: 'Invalid group name.' })
  assert.equal((await countNodes(q, access(null, { none: true }), { type: 'asset' }) as { total: number }).total, 0)
  t.close()
})

test('accessSql keeps its parameter order and gives ?N without a cast', () => {
  const p: unknown[] = ['x']
  const sql = accessSql(access('aaaaaaaa-1111-4111-8111-111111111111', { types: ['asset'], rules: [], breach: true }), 'n', p)
  assert.deepEqual(p, ['x', 'aaaaaaaa-1111-4111-8111-111111111111', '["asset"]', '[]'])
  assert.equal(sql, "(((n.tenant_id IS NULL AND n.visibility = 'all_staff') OR (n.tenant_id = ?2 AND n.type IN (SELECT value FROM json_each(?3)) AND (n.type <> 'problem' OR json_extract(n.props,'$.rule') IN (SELECT value FROM json_each(?4))))))")
})

// ---- Semantic search: Vectorize finds the nearest vectors, one D1 read re-checks access and returns the rows ----
const DIMS = 768
let seedState = 12345
const rnd = () => { seedState = (seedState * 1664525 + 1013904223) % 4294967296; return seedState / 4294967296 - 0.5 }
const unitVec = (): number[] => { const v = Array.from({ length: DIMS }, rnd); const n = Math.sqrt(v.reduce((s, x) => s + x * x, 0)); return v.map(x => x / n) }
const withEmbedding = (t: T, n: N, vec: number[]) => {
  node(t, n)
  t.raw.prepare(`UPDATE kg_nodes SET embedding = ? WHERE key = ?`).run(JSON.stringify(vec), n.key)
}
const EMBED_STOP_ONLY = 'what is the' // no keyword words: only the semantic branch runs
function semEnv(t: T, vec: number[]) {
  const counts = { ai: 0 }
  const env = testEnv(t, { AI: { run: async () => { counts.ai++; return { data: [vec] } } } as unknown as Env })
  const stmts: string[] = []
  const base = kgQuery(env)
  const q = (async (text: string, params?: unknown[], decode?: never) => { stmts.push(text); return base(text, params, decode) }) as typeof base
  return { env, q, counts, stmts, index: env.VECTORIZE as unknown as ReturnType<typeof fakeVectorize> }
}
const search = (q: ReturnType<typeof kgQuery>, env: Env, a: Access, text = EMBED_STOP_ONLY, opts: Parameters<typeof searchGraphDetailed>[4] = {}) =>
  searchGraphDetailed(q, env, a, text, opts)

test('semantic search returns the nearest visible nodes in Vectorize order', async () => {
  const { t, A } = await world()
  const vecs = Array.from({ length: 30 }, unitVec)
  vecs.forEach((v, i) => withEmbedding(t, { key: `doc:n${i}`, tenant: A, type: 'advisory' }, v))
  const target = vecs[7]!
  const s = semEnv(t, target)
  await pushVectors(kgQuery(s.env), s.env)
  const r = await search(s.q, s.env, access(A))
  assert.equal(r.branches.semantic, 'ok')
  assert.equal(r.results[0]!.key, 'doc:n7', 'the node whose own vector is the query is nearest')
  assert.equal(r.status, 'ok')
  t.close()
})

test('a stale vector whose node moved to another company is dropped by the D1 re-check', async () => {
  const { t, A, B } = await world()
  const v = unitVec()
  withEmbedding(t, { key: 'asset:moving', tenant: A }, v)
  withEmbedding(t, { key: 'asset:other', tenant: A }, unitVec())
  const s = semEnv(t, v)
  await pushVectors(kgQuery(s.env), s.env)
  assert.equal((await search(s.q, s.env, access(A))).results[0]?.key, 'asset:moving')
  t.raw.prepare(`UPDATE kg_nodes SET tenant_id = ? WHERE key = 'asset:moving'`).run(B) // moved in D1; the index is not pushed
  const a = await search(s.q, s.env, access(A))
  assert.ok(!a.results.some(x => x.key === 'asset:moving'), 'the old company no longer sees it')
  const b = await search(s.q, s.env, access(B)) // Vectorize still says scope = A, so B's filter does not even ask for it
  assert.deepEqual(b.results, [])
  // The stale vector is still in the index under the old scope: the re-check, not the filter, is what holds the line.
  const stale = await s.index.query(v, { topK: 5, returnMetadata: 'all' })
  assert.equal(stale.matches[0]?.metadata?.key, 'asset:moving')
  assert.equal(stale.matches[0]?.metadata?.scope, A)
  t.close()
})

test('a node whose embedding was cleared is not returned before the push catches up', async () => {
  const { t, A } = await world()
  const v = unitVec()
  withEmbedding(t, { key: 'asset:cleared', tenant: A }, v)
  const s = semEnv(t, v)
  await pushVectors(kgQuery(s.env), s.env)
  assert.equal((await search(s.q, s.env, access(A))).results.length, 1)
  t.raw.prepare(`UPDATE kg_nodes SET embedding = NULL WHERE key = 'asset:cleared'`).run()
  const r = await search(s.q, s.env, access(A))
  assert.deepEqual(r.results, [])
  assert.equal(r.status, 'no_match')
  t.close()
})

test('a semantic search costs one AI call, one Vectorize query and one D1 statement', async () => {
  const { t, A } = await world()
  const v = unitVec()
  withEmbedding(t, { key: 'asset:one', tenant: A }, v)
  const s = semEnv(t, v)
  await pushVectors(kgQuery(s.env), s.env)
  s.stmts.length = 0
  s.index.calls.length = 0
  const r = await search(s.q, s.env, access(A))
  assert.equal(r.results.length, 1)
  assert.equal(s.counts.ai, 1)
  assert.deepEqual(s.index.calls, ['query'])
  assert.equal(s.stmts.length, 1)
  t.close()
})

test("topK 40 with metadata stays within Vectorize's 50 limit", async () => {
  const { t, A } = await world()
  const vecs = Array.from({ length: 60 }, unitVec)
  vecs.forEach((v, i) => withEmbedding(t, { key: `doc:k${i}`, tenant: A, type: 'advisory' }, v))
  const s = semEnv(t, vecs[0]!)
  await pushVectors(kgQuery(s.env), s.env)
  const seen: Array<VectorizeQueryOptions | undefined> = []
  const real = s.index.query.bind(s.index)
  s.index.query = (async (vec: number[], o?: VectorizeQueryOptions) => { seen.push(o); return real(vec, o) }) as typeof s.index.query
  const r = await search(s.q, s.env, access(A), EMBED_STOP_ONLY, { limit: 25 })
  assert.equal(r.branches.semantic, 'ok', 'the fake throws above 50 with metadata')
  assert.equal(seen[0]?.topK, 40)
  assert.equal(seen[0]?.returnMetadata, 'all')
  assert.equal(r.results.length, 25)
  t.close()
})

test('semantic search respects the type filter, the role\'s types and the breach flag', async () => {
  const { t, A } = await world()
  const v = unitVec()
  withEmbedding(t, { key: 'doc:d', tenant: A, type: 'advisory' }, v)
  withEmbedding(t, { key: 'breach:b', tenant: A, type: 'breach' }, v)
  withEmbedding(t, { key: 'asset:analyst', tenant: A, role: 'analyst' }, v)
  const s = semEnv(t, v)
  await pushVectors(kgQuery(s.env), s.env)
  const keys = async (a: Access, types?: string[]) => (await search(s.q, s.env, a, EMBED_STOP_ONLY, { types })).results.map(x => x.key).sort()
  assert.deepEqual(await keys(access(A)), ['asset:analyst', 'doc:d'])
  assert.deepEqual(await keys(access(A, { breach: true })), ['asset:analyst', 'breach:b', 'doc:d'])
  assert.deepEqual(await keys(access(A), ['advisory']), ['doc:d'])
  assert.deepEqual(await keys(access(A), ['breach']), [])
  assert.deepEqual(await keys(access(A, { types: [] })), [])
  assert.deepEqual(await keys(access(A, { types: ['asset'] })), ['asset:analyst'])
  t.close()
})

test('an empty type list means no type filter in semantic search, as in the Neon era', async () => {
  const { t, A } = await world()
  const v = unitVec()
  withEmbedding(t, { key: 'doc:d', tenant: A, type: 'advisory' }, v)
  withEmbedding(t, { key: 'asset:a', tenant: A, type: 'asset' }, v)
  const s = semEnv(t, v)
  await pushVectors(kgQuery(s.env), s.env)
  const r = await search(s.q, s.env, access(A), EMBED_STOP_ONLY, { types: [] })
  assert.deepEqual(r.results.map(x => x.key).sort(), ['asset:a', 'doc:d'])
  t.close()
})

async function priorityWorld() {
  const w = await world()
  node(w.t, { key: 'event:p1a', tenant: w.A, type: 'event', title: 'alert one', body: 'alert on web', props: { open: true, priority: 'P1' } })
  node(w.t, { key: 'event:p1b', tenant: w.A, type: 'event', title: 'alert two', body: 'alert on db', props: { open: true, priority: 'P1' } })
  node(w.t, { key: 'event:p1c', tenant: w.A, type: 'event', title: 'alert three', body: 'alert closed', props: { open: false, priority: 'P1' } })
  node(w.t, { key: 'event:p2', tenant: w.A, type: 'event', title: 'alert four', body: 'alert on mail', props: { open: true, priority: 'P2' } })
  node(w.t, { key: 'event:p1x', tenant: w.B, type: 'event', title: 'alert other', body: 'alert other company', props: { open: true, priority: 'P1' } })
  return w
}

test('count_nodes counts open events by priority', async () => {
  const { t, A } = await priorityWorld()
  const r = await countNodes(kgQuery(testEnv(t)), access(A), { type: 'event', where: { open: true, priority: 'P1' } })
  assert.equal((r as CountResult).total, 2)
  t.close()
})

test('search_graph with priority P1 returns only P1 events of the caller\'s company', async () => {
  const { t, A } = await priorityWorld()
  const r = await searchGraphDetailed(kgQuery(testEnv(t)), noAi, access(A), 'alert', { types: ['event'], priority: 'P1', mode: 'keyword' })
  assert.deepEqual(r.results.map((n) => n.key).sort(), ['event:p1a', 'event:p1b', 'event:p1c'])
  assert.ok(r.results.every((n) => (n.props as Record<string, unknown>).priority === 'P1'))
  t.close()
})

test('semantic search re-checks the priority filter in D1', async () => {
  const { t, A } = await world()
  const v = unitVec()
  withEmbedding(t, { key: 'event:s1', tenant: A, type: 'event', props: { priority: 'P1' } }, v)
  withEmbedding(t, { key: 'event:s2', tenant: A, type: 'event', props: { priority: 'P2' } }, v)
  const s = semEnv(t, v)
  await pushVectors(kgQuery(s.env), s.env)
  const r = await search(s.q, s.env, access(A), EMBED_STOP_ONLY, { types: ['event'], priority: 'P1' })
  assert.equal(r.branches.semantic, 'ok')
  assert.deepEqual(r.results.map((n) => n.key), ['event:s1'])
  t.close()
})
