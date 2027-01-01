// The Knowledge review page's API (routes/knowledge.ts): platform superadmin only. It lists what the knowledge base
// learned by itself from official pages, with a way to remove an entry, and the gaps, ratings and release check.
import test from 'node:test'
import assert from 'node:assert/strict'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedTenant, seedUser } from '../db/testing/seed'
import { kbDrafts, kbLearned } from '../db/schema.d1'
import { searchKnowledge } from '../kg/knowledge'
import { clearLearnedCache, learnedEntries } from '../knowledge/learned'
import { BUNDLED } from '../knowledge/releases'

const json = async (r: Response) => (await r.json()) as Record<string, any>

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saH = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const boss = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const bossH = await authHeaders(env, { userId: boss, role: 'tenant_superadmin', tenantId, username: 'boss' })
  await t.db.run(sql`INSERT INTO kb_drafts (draft_id, phrase, title, tags, guidance, source_url, source_name, status, decided_at)
    VALUES ('d-1', 'zzqx flurbo wibblewort', 'Zzqx flurbo', '["zzqx","flurbo"]', 'Turn off wibblewort on every zzqx flurbo server.', 'https://cwe.mitre.org/data/definitions/79.html', 'MITRE CWE', 'approved', strftime('%Y-%m-%dT%H:%M:%fZ','now'))`)
  await t.db.run(sql`INSERT INTO kb_learned (entry_id, draft_id, title, tags, guidance, source_url, source_name, reviewed)
    SELECT 7, draft_id, title, tags, guidance, source_url, source_name, '2027-01-02' FROM kb_drafts WHERE draft_id = 'd-1'`)
  await t.db.run(sql`INSERT INTO kb_gaps (phrase, count, first_seen, last_seen) VALUES ('kerberoasting detection', 4, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'))`)
  await t.db.run(sql`INSERT INTO kb_feedback (user_id, tenant_id, answer_key, rating, tools, sources) VALUES
    (${boss}, ${tenantId}, 'a1', 'up', '["search_knowledge"]', '[{"type":"knowledge","key":"kb-001"}]'),
    (${boss}, ${tenantId}, 'a2', 'down', '[]', '[{"type":"knowledge","key":"kb-001"},{"type":"official","key":"official"}]')`)
  clearLearnedCache()
  const call = (method: string, path: string, headers: Record<string, string>, body?: unknown) => callApi(env, method, `/api/v1/knowledge${path}`, { headers, body })
  return { t, env, call, saH, bossH, sa }
}

test('only the platform superadmin reaches the review page; it lists what was learned, gaps, ratings and releases', async () => {
  const w = await world()
  try {
    assert.equal((await w.call('GET', '/review', w.bossH)).status, 403)
    assert.equal((await w.call('DELETE', '/learned/7', w.bossH)).status, 403)
    assert.equal((await w.call('POST', '/learn', w.bossH)).status, 403)
    const body = await json(await w.call('GET', '/review', w.saH))
    assert.deepEqual(body.learned.map((e: any) => [e.id, e.phrase, e.source_name]), [['kl-7', 'zzqx flurbo wibblewort', 'MITRE CWE']])
    assert.deepEqual(body.learned[0].tags, ['zzqx', 'flurbo'])
    assert.equal(body.gaps[0].phrase, 'kerberoasting detection')
    assert.equal(body.gaps[0].count, 4)
    assert.deepEqual(body.feedback.totals, { up: 1, down: 1 })
    assert.deepEqual(body.feedback.refs, [{ type: 'knowledge', key: 'kb-001', up: 1, down: 1 }])
    assert.deepEqual(body.releases.bundled, BUNDLED)
  } finally { w.t.close() }
})

test('Remove takes an entry out of search_knowledge; a missing one is 404', async () => {
  const w = await world()
  try {
    assert.equal(searchKnowledge('zzqx flurbo wibblewort', [], 4, await learnedEntries(w.t.db))[0]?.id, 'kl-7')
    assert.equal((await w.call('DELETE', '/learned/7', w.saH)).status, 200)
    assert.equal((await w.t.db.select().from(kbLearned)).length, 0)
    assert.equal((await w.t.db.select().from(kbDrafts))[0]!.status, 'rejected')
    assert.equal(searchKnowledge('zzqx flurbo wibblewort', [], 4, await learnedEntries(w.t.db)).length, 0)
    assert.equal((await w.call('DELETE', '/learned/7', w.saH)).status, 404)
    assert.equal((await w.call('DELETE', '/learned/abc', w.saH)).status, 404)
  } finally { w.t.close() }
})

test('"Learn from gaps now" does not start while another learning run is going', async () => {
  const w = await world()
  try {
    await w.env.KV_CACHE.put('kb_learn_lock', '1')
    assert.equal((await w.call('POST', '/learn', w.saH)).status, 409)
  } finally { w.t.close() }
})
