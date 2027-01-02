// The vector queue and its push to Vectorize: the triggers that fill kg_vector_outbox, the push, the id and metadata
// rules, and the proof that vectorFilter admits exactly what accessSql admits.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { fakeVectorize } from '../db/testing/fakeVectorize'
import { kgQuery, type Q } from './store'
import { accessSql, type Access } from './access'
import { TENANT_RULES, TENANT_TYPES } from './typeAccess'
import { runKgSync } from './sync'
import { refreshProblems } from './problems'
import { VECTOR_DIMS, pushVectors, vectorFilter, vectorId, vectorMeta } from './vectors'
import type { Env } from '../types'

const raw = (t: ReturnType<typeof testDb>, sql: string, ...p: unknown[]) => t.raw.prepare(sql).all(...(p as never[])) as Array<Record<string, unknown>>
const EMB = JSON.stringify(Array.from({ length: VECTOR_DIMS }, (_, i) => ((i % 7) + 1) / 10))
const EMB2 = JSON.stringify(Array.from({ length: VECTOR_DIMS }, (_, i) => ((i % 5) + 1) / 10))
const unit = (i: number) => Array.from({ length: 3 }, (_, k) => (k === i % 3 ? 1 : 0.1))
const queue = (t: ReturnType<typeof testDb>) => Object.fromEntries(raw(t, `SELECT key, seq FROM kg_vector_outbox`).map(r => [r.key, r.seq]))
const addNode = (t: ReturnType<typeof testDb>, key: string, over: { tenant?: string | null; vis?: string; rg?: string; type?: string; emb?: string | null } = {}) =>
  t.raw.prepare(`INSERT INTO kg_nodes (key, tenant_id, visibility, role_group, type, title, body, embedding) VALUES (?, ?, ?, ?, ?, 't', 'b', ?)`)
    .run(key, over.tenant ?? null, over.vis ?? 'all_staff', over.rg ?? 'all', over.type ?? 'doc', over.emb === undefined ? EMB : over.emb)

test('vectorFilter admits exactly the nodes accessSql admits', async () => {
  const t = testDb()
  const A = await seedTenant(t.db), B = await seedTenant(t.db)
  const scopes: Array<[string, { tenant: string | null; vis: string }]> = [
    ['A', { tenant: A, vis: 'company' }], ['B', { tenant: B, vis: 'company' }],
    ['all', { tenant: null, vis: 'all_staff' }], ['plat', { tenant: null, vis: 'platform' }]]
  const f = fakeVectorize({ dims: 3 })
  const vecs: Array<{ id: string; values: number[]; metadata: Record<string, string> }> = []
  let n = 0
  // company scopes hold company types; shared scopes hold shared types (docs, ATT&CK techniques), as in production
  for (const [sn, s] of scopes) for (const rg of ['all', 'analyst']) for (const type of (s.tenant ? ['asset', 'breach'] : ['doc', 'technique'])) {
    const key = `${sn}:${rg}:${type}`
    addNode(t, key, { ...s, rg, type, emb: null })
    vecs.push({ id: await vectorId(key), values: unit(n++), metadata: vectorMeta({ key, tenant_id: s.tenant, visibility: s.vis, role_group: rg, type }) })
  }
  await f.upsert(vecs)
  const keyOf = new Map<string, string>()
  for (const v of vecs) keyOf.set(v.id, v.metadata.key!)
  const FULL = { types: TENANT_TYPES, rules: TENANT_RULES }
  const accesses: Access[] = [
    { tenantId: null, platform: false, analyst: false, none: true },
    ...[FULL, { types: ['posture', 'status'], rules: [] }, { types: ['asset'], rules: [] }, {}].flatMap(role => [true, false].flatMap(breach => [
      { tenantId: null, platform: true, analyst: true, none: false, breach, ...role },
      { tenantId: A, platform: true, analyst: true, none: false, breach, ...role },
      { tenantId: A, platform: false, analyst: true, none: false, breach, ...role }])),
    { tenantId: A, platform: false, analyst: true, none: false, ...FULL }, // breach flag missing: fails closed
  ]
  let cells = 0
  const TYPE_SETS = [undefined, ['asset'], ['breach'], ['asset', 'breach'], ['doc'], ['technique', 'asset']]
  for (const a of accesses) for (const types of TYPE_SETS) {
    const params: unknown[] = []
    const where = accessSql(a, 'n', params)
    const sql = ((await t.d1.prepare(`SELECT key, type FROM kg_nodes n WHERE ${where}`).bind(...params).all()).results as Array<Record<string, unknown>>)
      .filter(r => !types || types.includes(r.type as string)).map(r => r.key as string).sort()
    const filter = vectorFilter(a, types)
    const got = filter ? (await f.query(unit(0), { topK: 100, filter })).matches.map(m => keyOf.get(m.id)!).sort() : []
    assert.deepEqual(got, sql, `access ${JSON.stringify(a)} types ${JSON.stringify(types)}`)
    cells++
  }
  assert.equal(cells, accesses.length * TYPE_SETS.length)
  assert.equal(vectorFilter({ tenantId: null, platform: false, analyst: false, none: true }), null)
  assert.equal(vectorFilter({ tenantId: A, platform: false, analyst: true, none: false, breach: false }, ['breach']), null)
  assert.ok(JSON.stringify(vectorFilter({ tenantId: A, platform: true, analyst: true, none: false, breach: true }, ['asset', 'breach'])).length < 2048)
  t.close()
})

test('an embedded node insert, embedding change, embedding clear, tenant move and delete each queue one vector change; a text change on an unembedded node queues none', async () => {
  const t = testDb()
  const A = await seedTenant(t.db), B = await seedTenant(t.db)
  const step = (what: string, run: () => void, want: Record<string, number>) => { run(); assert.deepEqual(queue(t), want, what) }
  step('unembedded insert queues none', () => addNode(t, 'u', { emb: null }), {})
  step('text change on unembedded queues none', () => { t.raw.prepare(`UPDATE kg_nodes SET title = 'x', body = 'y' WHERE key = 'u'`).run() }, {})
  step('embedded insert', () => addNode(t, 'e', { tenant: A, vis: 'company' }), { e: 1 })
  step('text change on an embedded node, embedding unchanged', () => { t.raw.prepare(`UPDATE kg_nodes SET title = 'x' WHERE key = 'e'`).run() }, { e: 1 })
  step('embedding change', () => { t.raw.prepare(`UPDATE kg_nodes SET embedding = ? WHERE key = 'e'`).run(EMB2) }, { e: 2 })
  step('tenant move', () => { t.raw.prepare(`UPDATE kg_nodes SET tenant_id = ? WHERE key = 'e'`).run(B) }, { e: 3 })
  step('embedding clear', () => { t.raw.prepare(`UPDATE kg_nodes SET embedding = NULL WHERE key = 'e'`).run() }, { e: 4 })
  step('tenant move of an unembedded node queues nothing more', () => { t.raw.prepare(`UPDATE kg_nodes SET tenant_id = ? WHERE key = 'e'`).run(A) }, { e: 4 })
  step('embedding set again', () => { t.raw.prepare(`UPDATE kg_nodes SET embedding = ? WHERE key = 'e'`).run(EMB) }, { e: 5 })
  step('delete', () => { t.raw.prepare(`DELETE FROM kg_nodes WHERE key = 'e'`).run() }, { e: 6 })
  step('delete of an unembedded node queues none', () => { t.raw.prepare(`DELETE FROM kg_nodes WHERE key = 'u'`).run() }, { e: 6 })
  t.close()
})

test('deleting a tenant queues its embedded nodes for deletion (FK cascade)', async () => {
  const t = testDb()
  const A = await seedTenant(t.db)
  addNode(t, 'a1', { tenant: A, vis: 'company' })
  addNode(t, 'a2', { tenant: A, vis: 'company', emb: null })
  t.raw.exec(`DELETE FROM kg_vector_outbox`)
  t.raw.prepare(`DELETE FROM tenants WHERE tenant_id = ?`).run(A)
  assert.equal(raw(t, `SELECT count(*) AS n FROM kg_nodes`)[0]!.n, 0)
  assert.deepEqual(queue(t), { a1: 1 })
  t.close()
})

test('pushVectors upserts hashed ids with scope metadata, deletes gone nodes, and keeps a row whose seq changed after the read', async () => {
  const t = testDb()
  const A = await seedTenant(t.db)
  const vz = fakeVectorize()
  const env = testEnv(t, { VECTORIZE: vz })
  addNode(t, 'company:node', { tenant: A, vis: 'company', type: 'asset', rg: 'analyst' })
  addNode(t, 'system:' + 'k'.repeat(70), { vis: 'platform', type: 'doc' })
  addNode(t, 'gone')
  addNode(t, 'bad')
  vz.flush()
  await pushVectors(kgQuery(env), env) // settle the inserts above
  assert.equal(vz.size(), 4)
  assert.deepEqual(queue(t), {})
  t.raw.prepare(`DELETE FROM kg_nodes WHERE key = 'gone'`).run()
  t.raw.prepare(`UPDATE kg_nodes SET embedding = '[1,2]' WHERE key = 'bad'`).run()   // malformed: dropped
  t.raw.prepare(`UPDATE kg_nodes SET embedding = ? WHERE key = 'company:node'`).run(EMB2)
  addNode(t, 'racy')
  // a change lands between the read of the queue and its delete
  const real = kgQuery(env)
  let raced = false
  const q: Q = Object.assign(async (text: string, params?: unknown[], decode?: never) => {
    const r = await real(text, params, decode)
    if (!raced && /FROM kg_vector_outbox/.test(text)) { raced = true; t.raw.prepare(`UPDATE kg_nodes SET embedding = ? WHERE key = 'racy'`).run(EMB2) }
    return r
  }, { batch: real.batch!, stats: real.stats! })
  const r = await pushVectors(q, env)
  assert.deepEqual({ ...r }, { upserted: 2, deleted: 1, dropped: 1, left: 1 })
  assert.deepEqual(queue(t), { racy: 2 })
  assert.equal(vz.size(), 3, 'gone removed, the malformed node\'s old vector removed, racy added')
  assert.equal((await vz.getByIds([await vectorId('bad')])).length, 0)
  const id = await vectorId('company:node')
  const got = await vz.getByIds([id])
  assert.deepEqual(got[0]!.metadata, { key: 'company:node', scope: A, type: 'asset', role_group: 'analyst' })
  assert.equal(got[0]!.values.length, VECTOR_DIMS)
  assert.equal((await vz.getByIds([await vectorId('gone')])).length, 0)
  assert.deepEqual(vectorMeta({ key: 'k', tenant_id: null, visibility: 'platform', role_group: 'all', type: 'doc' }), { key: 'k', scope: 'platform', type: 'doc', role_group: 'all' })
  t.close()
})

test('a Vectorize failure leaves the queue intact and does not requeue the job', async () => {
  const t = testDb()
  addNode(t, 'n1'); addNode(t, 'n2')
  t.raw.exec(`DELETE FROM kg_outbox`)
  const calls: string[] = []
  const down = { upsert: async () => { calls.push('upsert'); throw new Error('vectorize down') }, deleteByIds: async () => { calls.push('delete'); throw new Error('down') } } as unknown as Env['VECTORIZE']
  const sent: unknown[] = []
  const env = testEnv(t, { VECTORIZE: down, ADVISORY_QUEUE: { send: async (m: unknown) => { sent.push(m) } } as unknown as Env['ADVISORY_QUEUE'] })
  const logged: string[] = []
  const origErr = console.error
  console.error = (...a: unknown[]) => { logged.push(a.map(String).join(' ')) }
  try {
    const r = await pushVectors(kgQuery(env), env)
    assert.deepEqual({ ...r }, { upserted: 0, deleted: 0, dropped: 0, left: 2 })
    assert.deepEqual(queue(t), { n1: 1, n2: 1 })
    await runKgSync(kgQuery(env), env, async () => {}, {})
  } finally { console.error = origErr }
  assert.deepEqual(sent, [], 'no follow-up job')
  assert.deepEqual(queue(t), { n1: 1, n2: 1 })
  assert.ok(logged.every(l => !l.includes(EMB.slice(0, 40))), 'no embedding in the log')
  t.close()
})

test('a 70-byte system key gets a 43-character id, and 10,000 keys give 10,000 ids', async () => {
  const key = 'system:' + 'x'.repeat(63)
  assert.equal(new TextEncoder().encode(key).length, 70)
  const id = await vectorId(key)
  assert.equal(id.length, 43)
  assert.match(id, /^[A-Za-z0-9_-]{43}$/)
  const ids = new Set<string>()
  for (let i = 0; i < 10_000; i++) ids.add(await vectorId(`asset:${i}`))
  assert.equal(ids.size, 10_000)
})

test('pushVectors of 500 queued vectors uses at most 4 D1 statements and 3 upsert calls', async () => {
  const t = testDb()
  const vz = fakeVectorize()
  const env = testEnv(t, { VECTORIZE: vz })
  const ins = t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, role_group, type, title, body, embedding) VALUES (?, 'all_staff', 'all', 'doc', 't', 'b', ?)`)
  for (let i = 0; i < 500; i++) ins.run(`doc:${i}`, EMB)
  assert.equal(raw(t, `SELECT count(*) AS n FROM kg_vector_outbox`)[0]!.n, 500)
  const q = kgQuery(env)
  const r = await pushVectors(q, env)
  assert.deepEqual({ ...r }, { upserted: 500, deleted: 0, dropped: 0, left: 0 })
  assert.ok(q.stats!.statements <= 4, `${q.stats!.statements} statements`)
  assert.equal(vz.calls.filter(c => c === 'upsert').length, 3)
  assert.equal(vz.size(), 500)
  t.close()
})

test('runKgSync with 6 companies, backfill and vector push stays within 400 statements', async () => {
  const t = testDb()
  for (let i = 0; i < 6; i++) {
    const tenantId = await seedTenant(t.db)
    for (let k = 0; k < 4; k++) await seedAsset(t.db, { tenantId, hostname: `h${i}-${k}`, ipAddress: `10.${i}.0.${k}`, criticalityScore: 9, isInternetFacing: true })
  }
  for (let i = 0; i < 40; i++) t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, type, title, body) VALUES (?, 'platform', 'doc', 't', 'b')`).run(`doc:${i}`)
  t.raw.prepare(`DELETE FROM kg_outbox WHERE table_name <> 'assets'`).run()
  const ai = { run: async (_m: string, i: { text: string[] }) => ({ data: i.text.map(() => JSON.parse(EMB) as number[]) }) } as unknown as Env['AI']
  const vz = fakeVectorize()
  const sent: unknown[] = []
  const env = testEnv(t, { AI: ai, VECTORIZE: vz, ADVISORY_QUEUE: { send: async (m: unknown) => { sent.push(m) } } as unknown as Env['ADVISORY_QUEUE'] })
  const q = kgQuery(env)
  await runKgSync(q, env, tenantId => refreshProblems(q, env, tenantId), { signalled: true })
  assert.ok(q.stats!.statements <= 400, `${q.stats!.statements} statements`)
  console.log(`[measure] runKgSync + vector push: ${q.stats!.statements} statements, ${vz.size()} vectors`)
  assert.ok(vz.size() > 0, 'vectors were pushed')
  t.close()
})

test('a malformed embedding is dropped from the queue and its old vector is deleted from the index', async () => {
  const t = testDb()
  const vz = fakeVectorize()
  const env = testEnv(t, { VECTORIZE: vz })
  addNode(t, 'bad')
  vz.flush()
  await pushVectors(kgQuery(env), env)
  assert.equal((await vz.getByIds([await vectorId('bad')])).length, 1)
  t.raw.prepare(`UPDATE kg_nodes SET embedding = '[1,2]' WHERE key = 'bad'`).run()
  const r = await pushVectors(kgQuery(env), env)
  assert.deepEqual({ ...r }, { upserted: 0, deleted: 0, dropped: 1, left: 0 })
  assert.deepEqual(queue(t), {})
  assert.equal((await vz.getByIds([await vectorId('bad')])).length, 0, 'no stale vector left')
  t.close()
})

test('one vector Vectorize always rejects does not hold back the others: they are pushed, the poison row stays queued', async () => {
  const t = testDb()
  const vz = fakeVectorize()
  const poison = await vectorId('doc:7')
  const calls: number[] = []
  const wrapped = {
    upsert: async (vs: Array<{ id: string }>) => { calls.push(vs.length); if (vs.some(v => v.id === poison)) throw new Error('rejected'); return vz.upsert(vs as never) },
    deleteByIds: (ids: string[]) => vz.deleteByIds(ids),
  } as unknown as Env['VECTORIZE']
  const env = testEnv(t, { VECTORIZE: wrapped })
  const ins = t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, role_group, type, title, body, embedding) VALUES (?, 'all_staff', 'all', 'doc', 't', 'b', ?)`)
  for (let i = 0; i < 300; i++) ins.run(`doc:${i}`, EMB)
  const logged: string[] = []
  const origErr = console.error
  console.error = (...a: unknown[]) => { logged.push(a.map(String).join(' ')) }
  try {
    const r = await pushVectors(kgQuery(env), env)
    assert.deepEqual({ ...r }, { upserted: 299, deleted: 0, dropped: 0, left: 1 })
  } finally { console.error = origErr }
  assert.deepEqual(queue(t), { 'doc:7': 1 })
  assert.equal(vz.size(), 299)
  assert.ok(calls.length <= 3 + 24, `${calls.length} upsert calls`)
  assert.equal(logged.length, 1)
  assert.ok(/chunk\(s\) failed/.test(logged[0]!) && !logged[0]!.includes('doc:7'), 'a counter, no key')
  // the poison alone is zero progress
  const again = await pushVectors(kgQuery(env), env)
  assert.deepEqual({ ...again }, { upserted: 0, deleted: 0, dropped: 0, left: 1 })
  t.close()
})

test('an outage (every call rejected) spends few calls and leaves everything queued', async () => {
  const t = testDb()
  let calls = 0
  const down = { upsert: async () => { calls++; throw new Error('down') }, deleteByIds: async () => { calls++; throw new Error('down') } } as unknown as Env['VECTORIZE']
  const env = testEnv(t, { VECTORIZE: down })
  const ins = t.raw.prepare(`INSERT INTO kg_nodes (key, visibility, role_group, type, title, body, embedding) VALUES (?, 'all_staff', 'all', 'doc', 't', 'b', ?)`)
  for (let i = 0; i < 500; i++) ins.run(`doc:${i}`, EMB)
  const origErr = console.error
  console.error = () => {}
  try {
    const r = await pushVectors(kgQuery(env), env)
    assert.deepEqual({ ...r }, { upserted: 0, deleted: 0, dropped: 0, left: 500 })
  } finally { console.error = origErr }
  assert.ok(calls <= 20, `${calls} calls`)
  assert.equal(Object.keys(queue(t)).length, 500)
  t.close()
})

test('a D1 error inside the vector push is a logged counter and zero progress: the job finishes and sends no follow-up', async () => {
  const t = testDb()
  addNode(t, 'n1')
  t.raw.exec(`DELETE FROM kg_outbox`)
  const sent: unknown[] = []
  const env = testEnv(t, { VECTORIZE: fakeVectorize(), ADVISORY_QUEUE: { send: async (m: unknown) => { sent.push(m) } } as unknown as Env['ADVISORY_QUEUE'] })
  const real = kgQuery(env)
  const q: Q = Object.assign(async (text: string, params?: unknown[], decode?: never) => {
    if (/FROM kg_vector_outbox ORDER BY rowid/.test(text)) throw new Error('D1_ERROR: secret-token-123 something broke')
    return real(text, params, decode)
  }, { batch: real.batch!, stats: real.stats! })
  const logged: string[] = []
  const origErr = console.error
  console.error = (...a: unknown[]) => { logged.push(a.map(String).join(' ')) }
  try { await runKgSync(q, env, async () => {}, {}) } finally { console.error = origErr }
  assert.deepEqual(sent, [])
  assert.equal(logged.length, 1)
  assert.ok(/vector push/.test(logged[0]!) && !logged[0]!.includes('secret-token-123'), 'a counter, no error text')
  assert.deepEqual(queue(t), { n1: 1 })
  t.close()
})
