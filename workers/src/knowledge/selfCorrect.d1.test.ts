// Knowledge corrects itself (knowledge/selfCorrect.ts, docs/superpowers/specs/2027-01-02-knowledge-no-review-design.md):
// no person reviews learned entries. One is removed when users rate it down, or when its official page changed.
import test from 'node:test'
import assert from 'node:assert/strict'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedTenant, seedUser } from '../db/testing/seed'
import { kbDrafts, kbLearned } from '../db/schema.d1'
import { searchKnowledge } from '../kg/knowledge'
import { REMOVAL_TEXT, clearLearnedCache, learnedEntries } from './learned'
import { recheckSources, removeDownvoted, textStillThere, weeklyKnowledgeRun } from './selfCorrect'
import type { LearnDeps } from './autoLearn'

type T = ReturnType<typeof testDb>

/** One learned entry with its approved draft; with id null AUTOINCREMENT picks the id. Returns the entry_id. */
export async function entry(t: T, id: number | null, o: { url?: string; guidance?: string; createdAt?: string; checkedAt?: string | null; phrase?: string } = {}): Promise<number> {
  const draft = `d-${Math.random().toString(36).slice(2)}`
  const url = o.url ?? `https://cwe.mitre.org/data/definitions/${id ?? 1}.html`
  await t.db.run(sql`INSERT INTO kb_drafts (draft_id, phrase, title, tags, guidance, source_url, source_name, status, decided_at)
    VALUES (${draft}, ${o.phrase ?? `entry ${id ?? draft} phrase`}, ${`Zzqx flurbo ${id ?? ''}`}, '["zzqx","flurbo"]', ${o.guidance ?? 'Turn off wibblewort on every zzqx flurbo server.'},
      ${url}, 'MITRE CWE', 'approved', strftime('%Y-%m-%dT%H:%M:%fZ','now'))`)
  const created = o.createdAt ?? new Date().toISOString()
  if (id === null) {
    await t.db.run(sql`INSERT INTO kb_learned (draft_id, title, tags, guidance, source_url, source_name, reviewed, created_at, checked_at)
      SELECT draft_id, title, tags, guidance, source_url, source_name, '2027-01-02', ${created}, ${o.checkedAt ?? null} FROM kb_drafts WHERE draft_id = ${draft}`)
  } else {
    await t.db.run(sql`INSERT INTO kb_learned (entry_id, draft_id, title, tags, guidance, source_url, source_name, reviewed, created_at, checked_at)
      SELECT ${id}, draft_id, title, tags, guidance, source_url, source_name, '2027-01-02', ${created}, ${o.checkedAt ?? null} FROM kb_drafts WHERE draft_id = ${draft}`)
  }
  const [row] = await t.db.select({ id: kbLearned.entryId }).from(kbLearned).where(sql`draft_id = ${draft}`)
  return row!.id
}

/** One rating of an answer that cited these knowledge keys. */
export async function rate(t: T, userId: string, answerKey: string, rating: 'up' | 'down', keys: string[], type = 'knowledge') {
  const sources = JSON.stringify(keys.map(key => ({ type, key })))
  await t.db.run(sql`INSERT INTO kb_feedback (user_id, tenant_id, answer_key, rating, tools, sources) VALUES (${userId}, NULL, ${answerKey}, ${rating}, '[]', ${sources})`)
}

export async function users(t: T, n: number): Promise<string[]> {
  const tenantId = await seedTenant(t.db)
  const out: string[] = []
  for (let i = 0; i < n; i++) out.push(await seedUser(t.db, { tenantId, role: 'tenant_user', username: `u${i}` }))
  return out
}

test('downs from 3 different users remove a learned entry when they outnumber its ups', async () => {
  const t = testDb()
  try {
    clearLearnedCache()
    await entry(t, 7)
    const [a, b, c, d, e] = await users(t, 5)
    for (const u of [a!, b!, c!]) await rate(t, u, `x-${u}`, 'down', ['kl-7'])
    for (const u of [d!, e!]) await rate(t, u, `y-${u}`, 'up', ['kl-7'])
    await learnedEntries(t.db)
    assert.deepEqual(await removeDownvoted(t.db), [7])
    assert.equal((await t.db.select().from(kbLearned)).length, 0)
    const [dr] = await t.db.select().from(kbDrafts)
    assert.equal(dr!.status, 'rejected'); assert.equal(dr!.decidedBy, null); assert.equal(dr!.reason, REMOVAL_TEXT.feedback)
    const log = t.raw.prepare("SELECT user_id, tenant_id, new_state FROM audit_logs WHERE action_type = 'kb_learned_auto_removed'").all() as any[]
    assert.equal(log.length, 1); assert.equal(log[0].user_id, null); assert.equal(log[0].tenant_id, null)
    const st = JSON.parse(log[0].new_state)
    assert.deepEqual({ entry: st.entry, reason: st.reason }, { entry: 'kl-7', reason: 'feedback' })
    assert.equal(searchKnowledge('zzqx flurbo', [], 4, await learnedEntries(t.db)).length, 0)
  } finally { t.close() }
})

test('3 downs from one user do not remove it', async () => {
  const t = testDb()
  try {
    await entry(t, 7)
    const [a] = await users(t, 1)
    for (const k of ['a1', 'a2', 'a3']) await rate(t, a!, k, 'down', ['kl-7'])
    assert.deepEqual(await removeDownvoted(t.db), [])
    assert.equal((await t.db.select().from(kbLearned)).length, 1)
  } finally { t.close() }
})

test('downs that do not outnumber ups do not remove it', async () => {
  const t = testDb()
  try {
    await entry(t, 7)
    const us = await users(t, 6)
    for (const u of us.slice(0, 3)) await rate(t, u, `x-${u}`, 'down', ['kl-7'])
    for (const u of us.slice(3)) await rate(t, u, `y-${u}`, 'up', ['kl-7'])
    assert.deepEqual(await removeDownvoted(t.db), [])
  } finally { t.close() }
})

test('an answer citing the entry twice counts once; curated, product and other-type refs are ignored', async () => {
  const t = testDb()
  try {
    await entry(t, 7)
    await entry(t, 8)
    const [a, b, c, d, e] = await users(t, 5)
    for (const u of [a!, b!, c!]) await rate(t, u, `x-${u}`, 'down', ['kl-7'])
    await rate(t, d!, 'y-d', 'up', ['kl-7', 'kl-7'])
    await rate(t, e!, 'y-e', 'up', ['kl-7'])
    for (const u of [a!, b!, c!]) await rate(t, u, `z-${u}`, 'down', ['kb-001', 'ph-026'])
    for (const u of [a!, b!, c!]) await rate(t, u, `o-${u}`, 'down', ['kl-8'], 'official')
    assert.deepEqual(await removeDownvoted(t.db), [7])
    assert.deepEqual((await t.db.select({ id: kbLearned.entryId }).from(kbLearned)).map(r => r.id), [8])
  } finally { t.close() }
})

test('a re-learned entry gets a new id, so old downs never remove it', async () => {
  const t = testDb()
  try {
    await entry(t, 7)
    const us = await users(t, 3)
    for (const u of us) await rate(t, u, `x-${u}`, 'down', ['kl-7'])
    assert.deepEqual(await removeDownvoted(t.db), [7])
    assert.equal(await entry(t, null), 8)
    assert.deepEqual(await removeDownvoted(t.db), [])
  } finally { t.close() }
})

// ── Rule 2: source recheck ─────────────────────────────────────────

const OLD = '2026-09-01T00:00:00.000Z'
const A = 'Adversaries may abuse a valid Kerberos ticket-granting ticket (TGT) to obtain a service ticket that may be vulnerable to Brute Force.'
const B = 'Detection: enable Audit Kerberos Service Ticket Operations to log Kerberos TGS service ticket requests, event 4769 with RC4.'
const X = 'Unrelated paragraph about the web site layout and its menus for readers of this page.'
const LONG = `${A} ${B} ${X}`
const html = (...ps: string[]) => `<html><body><main>${ps.map(p => `<p>${p}</p>`).join('')}</main></body></html>`

type Page = { status: number; body?: string; type?: string } | 'throw'
function fakeFetch(pages: Record<string, Page>) {
  const fetched: string[] = []
  const d: Pick<LearnDeps, 'fetch'> = {
    // like the Workers runtime: fetch called as a method of another object throws
    fetch: (async function (this: unknown, url: string) {
      if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation')
      fetched.push(String(url))
      const p = pages[String(url)] ?? { status: 404, body: 'gone' }
      if (p === 'throw') throw new TypeError('network down')
      if (p.status >= 300 && p.status < 400) return new Response(null, { status: p.status, headers: { location: p.body ?? '' } })
      return new Response(p.body ?? '', { status: p.status, headers: { 'content-type': p.type ?? 'text/html; charset=utf-8' } })
    }) as unknown as typeof fetch,
  }
  return { d, fetched }
}
const cwe = (n: number) => `https://cwe.mitre.org/data/definitions/${n}.html`
const checkedOf = async (t: T) => t.raw.prepare('SELECT entry_id AS id, checked_at AS at FROM kb_learned ORDER BY entry_id').all() as Array<{ id: number; at: string | null }>
const ISO = /^\d{4}-\d{2}-\d{2}T/

test('textStillThere: every saved passage, with " …" cuts removed, is still on the page after the whitespace clean-up', () => {
  assert.equal(textStillThere(`${A}\n\n${B}`, [X, A, B]), true)
  assert.equal(textStillThere(A, [A.replace(/ /g, '  \n ')]), true)
  assert.equal(textStillThere(`${LONG.slice(0, 120)} …`, [LONG]), true)
  assert.equal(textStillThere(`${A}\n\n${B}`, [A]), false)
  assert.equal(textStillThere(A, [A.replace('ticket', 'token')]), false)
})

test('recheck removes an entry whose page is gone (404, 410), moved off the official sites, or no longer has the saved words', async () => {
  const t = testDb()
  try {
    for (const n of [1, 2, 3, 4]) await entry(t, n, { url: cwe(n), guidance: A, createdAt: OLD })
    const { d, fetched } = fakeFetch({
      [cwe(1)]: { status: 404 }, [cwe(2)]: { status: 410 }, [cwe(3)]: { status: 302, body: 'https://example.com/x' }, [cwe(4)]: { status: 200, body: html(X, B) },
    })
    const r = await recheckSources(t.db, d)
    assert.deepEqual([...r.removed].sort(), [1, 2, 3, 4])
    assert.equal((await t.db.select().from(kbLearned)).length, 0)
    for (const dr of await t.db.select().from(kbDrafts)) assert.equal(dr.reason, REMOVAL_TEXT.source_changed)
    const log = t.raw.prepare("SELECT user_id, new_state FROM audit_logs WHERE action_type = 'kb_learned_auto_removed'").all() as any[]
    assert.equal(log.length, 4)
    for (const l of log) { assert.equal(l.user_id, null); assert.equal(JSON.parse(l.new_state).reason, 'source_changed') }
    assert.ok(!fetched.includes('https://example.com/x'))
  } finally { t.close() }
})

test('recheck keeps an entry on 5xx, 429 and a network error without marking it checked; unchanged text is kept and marked checked', async () => {
  const t = testDb()
  try {
    for (const n of [1, 2, 3, 4]) await entry(t, n, { url: cwe(n), guidance: `${A}\n\n${B}`, createdAt: OLD })
    const { d, fetched } = fakeFetch({ [cwe(1)]: { status: 503 }, [cwe(2)]: { status: 429 }, [cwe(3)]: 'throw', [cwe(4)]: { status: 200, body: html(A, X, B) } })
    assert.deepEqual(await recheckSources(t.db, d), { checked: 1, removed: [], retry: 3 })
    const at = await checkedOf(t)
    assert.deepEqual(at.slice(0, 3).map(r => r.at), [null, null, null])
    assert.match(String(at[3]!.at), ISO)
    fetched.length = 0
    await recheckSources(t.db, d)
    assert.deepEqual(fetched, [cwe(1), cwe(2), cwe(3)])
  } finally { t.close() }
})

test('recheck takes at most 5 entries a run, oldest first, and only those not checked for 90 days', async () => {
  const t = testDb()
  try {
    const pages: Record<string, Page> = {}
    for (const n of [1, 2, 3, 4, 5, 6]) {
      await entry(t, n, { url: cwe(n), guidance: A, createdAt: `2026-09-0${n}T00:00:00.000Z` })
      pages[cwe(n)] = { status: 200, body: html(A) }
    }
    await entry(t, 7, { url: cwe(7), guidance: A, createdAt: OLD, checkedAt: new Date(Date.now() - 10 * 86_400_000).toISOString() })
    pages[cwe(7)] = { status: 200, body: html(A) }
    const { d, fetched } = fakeFetch(pages)
    await recheckSources(t.db, d)
    assert.deepEqual(fetched, [1, 2, 3, 4, 5].map(cwe))
    fetched.length = 0
    await recheckSources(t.db, d)
    assert.deepEqual(fetched, [cwe(6)])
  } finally { t.close() }
})

test('an entry whose stored link is no longer an allowed source is removed without a request', async () => {
  const t = testDb()
  try {
    const id = await entry(t, 1, { url: 'https://example.com/old', guidance: A, createdAt: OLD })
    const { d, fetched } = fakeFetch({})
    assert.deepEqual((await recheckSources(t.db, d)).removed, [id])
    assert.deepEqual(fetched, [])
  } finally { t.close() }
})

test('403, a page that is not text and too many redirects: kept and marked checked', async () => {
  const t = testDb()
  try {
    for (const n of [1, 2, 3]) await entry(t, n, { url: cwe(n), guidance: A, createdAt: OLD })
    const { d } = fakeFetch({
      [cwe(1)]: { status: 403 }, [cwe(2)]: { status: 200, body: '%PDF', type: 'application/pdf' },
      [cwe(3)]: { status: 301, body: cwe(31) }, [cwe(31)]: { status: 301, body: cwe(32) }, [cwe(32)]: { status: 301, body: cwe(33) },
    })
    const r = await recheckSources(t.db, d)
    assert.deepEqual(r.removed, []); assert.equal(r.checked, 3)
    for (const row of await checkedOf(t)) assert.match(String(row.at), ISO)
  } finally { t.close() }
})

// ── The weekly run ────────────────────────────────────────────────

const DESC = 'Adversaries may abuse a valid Kerberos ticket-granting ticket (TGT) or sniff network traffic to obtain a ticket-granting service (TGS) ticket that may be vulnerable to Brute Force. This is known as Kerberoasting.'
const DETECT = 'Detection: enable Audit Kerberos Service Ticket Operations to log Kerberos TGS service ticket requests. Watch for event 4769 with RC4 encryption (type 0x17) and many requests from one account.'
const PAGE = `<html><head><title>Steal or Forge Kerberos Tickets: Kerberoasting, Sub-technique T1558.003 - Enterprise | MITRE ATT&amp;CK&#174;</title>
<script>var a=1</script></head><body><nav><a>Kerberoasting</a><a>Process Injection</a></nav>
<main><h1>Steal or Forge Kerberos Tickets: Kerberoasting</h1><p>${DESC}</p><p>Unrelated paragraph about the web site layout and its menus for readers.</p>
<ul><li>${DETECT}</li></ul></main><footer>MITRE</footer></body></html>`

test('the weekly run removes down-rated entries first, then rechecks old ones, then learns', async () => {
  const t = testDb()
  try {
    clearLearnedCache()
    await entry(t, 1, { url: cwe(1), guidance: A, createdAt: OLD })
    await entry(t, 2, { url: cwe(2), guidance: A, createdAt: OLD })
    for (const u of await users(t, 3)) await rate(t, u, `x-${u}`, 'down', ['kl-1'])
    const gapUrl = 'https://attack.mitre.org/techniques/T1558/003/'
    await t.db.run(sql`INSERT INTO kb_gaps (phrase, count, first_seen, last_seen, source_url, source_name)
      VALUES ('kerberoasting service ticket detection', 3, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'), ${gapUrl}, 'MITRE ATT&CK')`)
    const { d: f, fetched } = fakeFetch({ [cwe(1)]: { status: 404 }, [cwe(2)]: { status: 404 }, [gapUrl]: { status: 200, body: PAGE } })
    const r = await weeklyKnowledgeRun(t.db, { fetch: f.fetch, model: async () => { throw new Error('no model call expected') } })
    assert.deepEqual(r.downvoted, [1]); assert.deepEqual(r.recheck.removed, [2]); assert.equal(r.learn.learned, 1)
    assert.ok(!fetched.includes(cwe(1)), 'a removed entry is not rechecked')
  } finally { t.close() }
})

// ── Final review fixes (2 Jan 2027) ──
test('the vote counts users, not rows: one user\'s many ups cannot shield an entry, nor many downs remove it', async () => {
  const t = testDb()
  try {
    await entry(t, 8)
    await entry(t, 9)
    const [a, b, c, d] = await users(t, 4)
    // three different users rate kl-8 down; one user posts five ups with fresh answer keys
    for (const u of [a!, b!, c!]) await rate(t, u, `x-${u}`, 'down', ['kl-8'])
    for (let i = 0; i < 5; i++) await rate(t, d!, `spam-${i}`, 'up', ['kl-8'])
    // kl-9: one user posts five downs with fresh answer keys; two other users rate it up
    for (let i = 0; i < 5; i++) await rate(t, a!, `many-${i}`, 'down', ['kl-9'])
    for (const u of [b!, c!]) await rate(t, u, `y-${u}`, 'up', ['kl-9'])
    // kl-9 has 1 down user and 2 up users: kept; kl-8 has 3 down users and 1 up user: removed
    assert.deepEqual(await removeDownvoted(t.db), [8])
  } finally { t.close() }
})

const NVD_DETAIL = 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094'
const NVD_TEXT = 'Malicious code was discovered in the upstream tarballs of xz, starting with version 5.6.0.'
const nvdFetch = (body: unknown, status = 200) => {
  const fetched: string[] = []
  const f = (async function (this: unknown, url: string) {
    if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation')
    fetched.push(String(url))
    if (String(url).startsWith('https://nvd.nist.gov/')) return new Response('<html><body><div id="app"></div></body></html>', { status: 200, headers: { 'content-type': 'text/html' } })
    return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  }) as unknown as typeof fetch
  return { f, fetched }
}
const nvdBody = (text: string) => ({ vulnerabilities: [{ cve: { id: 'CVE-2024-3094', descriptions: [{ lang: 'en', value: text }] } }] })

test('a learned CVE entry is rechecked through the NVD API, not its script-only detail page', async () => {
  const t = testDb()
  try {
    const id = await entry(t, null, { url: NVD_DETAIL, guidance: NVD_TEXT, createdAt: '2026-01-01T00:00:00.000Z', phrase: 'CVE-2024-3094' })
    const { f, fetched } = nvdFetch(nvdBody(NVD_TEXT))
    const r = await recheckSources(t.db, { fetch: f })
    assert.deepEqual(r.removed, [])
    assert.equal(r.checked, 1)
    assert.deepEqual(fetched, ['https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-3094'])
    const row = t.raw.prepare('SELECT checked_at FROM kb_learned WHERE entry_id = ?').get(id) as { checked_at: string | null }
    assert.ok(row.checked_at)
  } finally { t.close() }
})

test('a learned CVE entry whose NVD description changed is removed; NVD down keeps it for next week', async () => {
  const t = testDb()
  try {
    await entry(t, null, { url: NVD_DETAIL, guidance: NVD_TEXT, createdAt: '2026-01-01T00:00:00.000Z', phrase: 'CVE-2024-3094' })
    const down = await recheckSources(t.db, { fetch: nvdFetch({}, 503).f })
    assert.deepEqual([down.removed, down.retry], [[], 1])
    const changed = await recheckSources(t.db, { fetch: nvdFetch(nvdBody('Rejected reason: this candidate was withdrawn by its CNA and is not a vulnerability anymore at all.')).f })
    assert.equal(changed.removed.length, 1)
  } finally { t.close() }
})
