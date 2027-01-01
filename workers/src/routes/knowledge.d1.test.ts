// The Knowledge review page's API (routes/knowledge.ts): platform superadmin only; a draft is searched only after approval.
import test from 'node:test'
import assert from 'node:assert/strict'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedTenant, seedUser } from '../db/testing/seed'
import { kbDrafts, kbLearned } from '../db/schema.d1'
import { searchKnowledge } from '../kg/knowledge'
import { clearLearnedCache, learnedEntries } from '../knowledge/learned'

const json = async (r: Response) => (await r.json()) as Record<string, any>

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saH = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const boss = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const bossH = await authHeaders(env, { userId: boss, role: 'tenant_superadmin', tenantId, username: 'boss' })
  await t.db.run(sql`INSERT INTO kb_drafts (draft_id, phrase, title, tags, guidance, source_url, source_name)
    VALUES ('d-1', 'zzqx flurbo wibblewort', 'Harden zzqx flurbo', '["zzqx","flurbo"]', 'Turn off wibblewort on every zzqx flurbo server.', 'https://cwe.mitre.org/data/definitions/79.html', 'MITRE CWE')`)
  await t.db.run(sql`INSERT INTO kb_gaps (phrase, count, first_seen, last_seen) VALUES ('zzqx flurbo wibblewort', 4, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'))`)
  await t.db.run(sql`INSERT INTO kb_feedback (user_id, tenant_id, answer_key, rating, tools, sources) VALUES
    (${boss}, ${tenantId}, 'a1', 'up', '["search_knowledge"]', '[{"type":"knowledge","key":"kb-001"}]'),
    (${boss}, ${tenantId}, 'a2', 'down', '[]', '[{"type":"knowledge","key":"kb-001"},{"type":"asset","key":"x"}]')`)
  clearLearnedCache()
  const call = (method: string, path: string, headers: Record<string, string>, body?: unknown) => callApi(env, method, `/api/v1/knowledge${path}`, { headers, body })
  return { t, env, call, saH, bossH, sa }
}

test('only the platform superadmin reaches the review page', async () => {
  const w = await world()
  try {
    assert.equal((await w.call('GET', '/review', w.bossH)).status, 403)
    assert.equal((await w.call('POST', '/drafts/d-1/approve', w.bossH, {})).status, 403)
    const r = await w.call('GET', '/review', w.saH)
    assert.equal(r.status, 200)
    const body = await json(r)
    assert.deepEqual(body.drafts.map((d: any) => d.draft_id), ['d-1'])
    assert.deepEqual(body.gaps[0], { phrase: 'zzqx flurbo wibblewort', count: 4, last_seen: body.gaps[0].last_seen, source_url: null, source_name: null })
    assert.deepEqual(body.feedback.totals, { up: 1, down: 1 })
    assert.deepEqual(body.feedback.refs, [{ type: 'knowledge', key: 'kb-001', up: 1, down: 1 }])
    assert.deepEqual(body.releases.bundled, { attack: '20.0', cwe: '4.20' })
  } finally { w.t.close() }
})

test('approve puts the draft into the knowledge base, with edits checked; search_knowledge then finds it', async () => {
  const w = await world()
  try {
    assert.equal(searchKnowledge('zzqx flurbo wibblewort', [], 4, await learnedEntries(w.t.db)).length, 0)
    const bad = await w.call('POST', '/drafts/d-1/approve', w.saH, { tags: ['Not Valid!'] })
    assert.equal(bad.status, 400)
    const ok = await w.call('POST', '/drafts/d-1/approve', w.saH, { title: 'Harden zzqx flurbo servers' })
    assert.equal(ok.status, 200)
    const [learned] = await w.t.db.select().from(kbLearned)
    assert.equal(learned!.title, 'Harden zzqx flurbo servers')
    assert.equal(learned!.reviewedBy, w.sa)
    assert.equal((await w.t.db.select().from(kbDrafts))[0]!.status, 'approved')
    const hits = searchKnowledge('zzqx flurbo wibblewort', [], 4, await learnedEntries(w.t.db))
    assert.equal(hits[0]?.id, `kl-${learned!.entryId}`)
    assert.equal(hits[0]?.source.url, 'https://cwe.mitre.org/data/definitions/79.html')
    assert.equal((await w.call('POST', '/drafts/d-1/approve', w.saH, {})).status, 409, 'decided once')
  } finally { w.t.close() }
})

test('reject needs a reason and keeps the draft out of the knowledge base', async () => {
  const w = await world()
  try {
    assert.equal((await w.call('POST', '/drafts/d-1/reject', w.saH, {})).status, 400)
    assert.equal((await w.call('POST', '/drafts/d-1/reject', w.saH, { reason: 'Not an official page for this.' })).status, 200)
    const [d] = await w.t.db.select().from(kbDrafts)
    assert.equal(d!.status, 'rejected')
    assert.equal(d!.reason, 'Not an official page for this.')
    assert.equal((await w.t.db.select().from(kbLearned)).length, 0)
    assert.equal((await w.call('POST', '/drafts/nope/reject', w.saH, { reason: 'x'.repeat(5) })).status, 404)
  } finally { w.t.close() }
})

test('"Draft from gaps now" does not start while another drafting run is going', async () => {
  const w = await world()
  try {
    await w.env.KV_CACHE.put('kb_drafts_lock', '1')
    const r = await w.call('POST', '/drafts/generate', w.saH)
    assert.equal(r.status, 409)
  } finally { w.t.close() }
})
