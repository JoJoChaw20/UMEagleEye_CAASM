// What the chatbot could not answer (knowledge/gaps.ts): general words only, counted, kept 90 days; and the ratings.
import test from 'node:test'
import assert from 'node:assert/strict'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { kbFeedback, kbGaps } from '../db/schema.d1'
import { chatGapNoter, cleanPhrase, noteGap, recordFeedback, tenantHostWords } from './gaps'

test('cleanPhrase keeps general words and drops addresses, e-mails, ids and the tenant\'s own host names', () => {
  assert.equal(cleanPhrase('How do I require RDP Network Level Authentication?', []), 'how do i require rdp network level authentication')
  assert.equal(cleanPhrase('harden ssh on web-01 at 10.0.0.5', ['web-01']), 'harden ssh on at')
  assert.equal(cleanPhrase('mail admin@corp.my about fe80::1 and 3fa85f64-5717-4562-b3fc-2c963f66afa6 tls', []), 'mail about and tls')
  assert.equal(cleanPhrase('CVE-2024-3094 xz backdoor', []), 'cve-2024-3094 xz backdoor')
  assert.equal(cleanPhrase('web-01', ['WEB-01']), null, 'nothing general left')
  assert.equal(cleanPhrase('a', []), null)
  assert.equal(cleanPhrase('one two three four five six seven eight nine ten eleven twelve thirteen fourteen', [])!.split(' ').length, 12)
  assert.equal(cleanPhrase(`tls ${'x'.repeat(50)} config`, []), 'tls config')
})

test('noteGap counts a phrase, never stores a host name, and forgets phrases after 90 days', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    await seedAsset(t.db, { tenantId, hostname: 'db-prod-7' })
    await noteGap(t.db, tenantId, 'postgres hardening db-prod-7')
    await noteGap(t.db, tenantId, 'Postgres hardening db-prod-7', { url: 'https://www.postgresql.org/docs/', name: 'PostgreSQL' })
    await noteGap(t.db, null, 'x')
    const rows = await t.db.select().from(kbGaps)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.phrase, 'postgres hardening')
    assert.equal(rows[0]!.count, 2)
    assert.equal(rows[0]!.sourceUrl, 'https://www.postgresql.org/docs/')
    await t.db.run(sql`UPDATE kb_gaps SET last_seen = '2026-09-01T00:00:00.000Z'`)
    await noteGap(t.db, tenantId, 'kerberoasting detection')
    assert.deepEqual((await t.db.select().from(kbGaps)).map((r) => r.phrase), ['kerberoasting detection'])
  } finally { t.close() }
})

test('recordFeedback keeps one rating per person and answer, with tools and cited refs only', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'u' })
    const user = { userId, tenantId }
    await recordFeedback(t.db, user, { answer_key: '17', rating: 'up', tools: ['search_knowledge'], sources: [{ type: 'knowledge', key: 'kb-001' }] })
    await recordFeedback(t.db, user, { answer_key: '17', rating: 'down', tools: ['search_knowledge'], sources: [] })
    const rows = await t.db.select().from(kbFeedback)
    assert.equal(rows.length, 1)
    assert.equal(rows[0]!.rating, 'down')
    assert.deepEqual(rows[0]!.tools, ['search_knowledge'])
  } finally { t.close() }
})

test('recordFeedback keeps only refs that carry no words: knowledge ids, CVE and CWE lookups, and "official" without its key', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'u' })
    await recordFeedback(t.db, { userId, tenantId }, { answer_key: '18', rating: 'up', tools: ['search_knowledge', 'free text here!'], sources: [
      { type: 'knowledge', key: 'kb-001' }, { type: 'knowledge', key: 'kl-12' }, { type: 'knowledge', key: 'ph-005' }, { type: 'knowledge', key: 'web01 hardening' },
      { type: 'live', key: 'live:lookup_cve:cve-2024-3094' }, { type: 'live', key: 'live:lookup_cwe:cwe-79' }, { type: 'live', key: 'live:lookup_attack_technique:web01 stuff' },
      { type: 'official', key: 'official:web01 hardening' }, { type: 'asset', key: 'web01' },
    ] })
    const [row] = await t.db.select().from(kbFeedback)
    assert.deepEqual(row!.sources, [
      { type: 'knowledge', key: 'kb-001' }, { type: 'knowledge', key: 'kl-12' }, { type: 'knowledge', key: 'ph-005' },
      { type: 'live', key: 'live:lookup_cve:cve-2024-3094' }, { type: 'live', key: 'live:lookup_cwe:cwe-79' }, { type: 'official', key: 'official' },
    ])
    assert.deepEqual(row!.tools, ['search_knowledge'], 'tool names only')
  } finally { t.close() }
})

test('a host name is dropped by its first label too, and one chat notes a question once', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    await seedAsset(t.db, { tenantId, hostname: 'WEB01.corp.local' })
    await noteGap(t.db, tenantId, 'web01 patching guide')
    await noteGap(t.db, tenantId, 'web01.corp.local patching guide')
    const rows = await t.db.select().from(kbGaps)
    assert.deepEqual(rows.map((r) => [r.phrase, r.count]), [['patching guide', 2]])
    assert.deepEqual(await tenantHostWords(t.db, tenantId, ['web01', 'guide', 'web01.corp.local']), ['web01', 'web01.corp.local'])
    const pending: Promise<unknown>[] = []
    const noter = chatGapNoter(t.db, tenantId, (p) => { pending.push(p) })
    noter.note('kerberoasting detection steps')
    noter.note('kerberoasting detection steps', { url: 'https://attack.mitre.org/techniques/T1558/003/', name: 'MITRE ATT&CK' })
    await Promise.all(pending)
    const k = (await t.db.select().from(kbGaps)).find((r) => r.phrase === 'kerberoasting detection steps')!
    assert.equal(k.count, 1, 'counted once per chat')
    assert.equal(k.sourceUrl, 'https://attack.mitre.org/techniques/T1558/003/', 'the link found later is kept')
  } finally { t.close() }
})
