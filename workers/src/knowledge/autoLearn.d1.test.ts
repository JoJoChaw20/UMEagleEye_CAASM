// Auto-learning (knowledge/autoLearn.ts): for the most asked gaps, the official page's own paragraphs are saved word for
// word with the link and searched at once. No rewrite, so no review; the platform superadmin can remove an entry.
import test from 'node:test'
import assert from 'node:assert/strict'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { kbDrafts, kbLearned } from '../db/schema.d1'
import { searchKnowledge } from '../kg/knowledge'
import { NEVER_AGAIN_AT, OFF_TOPIC, learnFromGaps, pageParts, pickExcerpt, type LearnDeps } from './autoLearn'
import { clearLearnedCache, learnedEntries, removeLearned } from './learned'

const DESC = 'Adversaries may abuse a valid Kerberos ticket-granting ticket (TGT) or sniff network traffic to obtain a ticket-granting service (TGS) ticket that may be vulnerable to Brute Force. This is known as Kerberoasting.'
const DETECT = 'Detection: enable Audit Kerberos Service Ticket Operations to log Kerberos TGS service ticket requests. Watch for event 4769 with RC4 encryption (type 0x17) and many requests from one account.'
const PAGE = `<html><head><title>Steal or Forge Kerberos Tickets: Kerberoasting, Sub-technique T1558.003 - Enterprise | MITRE ATT&amp;CK&#174;</title>
<script>var a=1</script></head><body><nav><a>Kerberoasting</a><a>Process Injection</a></nav>
<main><h1>Steal or Forge Kerberos Tickets: Kerberoasting</h1><p>${DESC}</p><p>Unrelated paragraph about the web site layout and its menus for readers.</p>
<ul><li>${DETECT}</li></ul></main><footer>MITRE</footer></body></html>`

async function gap(t: ReturnType<typeof testDb>, phrase: string, count: number, url: string | null = null) {
  await t.db.run(sql`INSERT INTO kb_gaps (phrase, count, first_seen, last_seen, source_url, source_name)
    VALUES (${phrase}, ${count}, strftime('%Y-%m-%dT%H:%M:%fZ','now'), strftime('%Y-%m-%dT%H:%M:%fZ','now'), ${url}, ${url ? 'MITRE ATT&CK' : null})`)
}

function deps(pages: Record<string, { status: number; body: string }>, replies: string[] = []) {
  const fetched: string[] = []
  const asked: string[] = []
  const system: string[] = []
  const d: LearnDeps = {
    // like the Workers runtime: fetch called as a method of another object throws
    fetch: (async function (this: unknown, url: string) {
      if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation')
      fetched.push(String(url))
      const p = pages[String(url)] ?? { status: 404, body: 'gone' }
      if (p.status >= 300 && p.status < 400) return new Response(null, { status: p.status, headers: { location: p.body } })
      return new Response(p.body, { status: p.status, headers: { 'content-type': 'text/html; charset=utf-8' } })
    }) as unknown as typeof fetch,
    model: async (messages) => { system.push(String(messages[0]!.content)); asked.push(String(messages[messages.length - 1]!.content)); return replies.shift() ?? '{}' },
  }
  return { d, fetched, asked, system }
}

test('pageParts: the main part\'s paragraphs and list items, without menus or scripts; the title without the site name', () => {
  const p = pageParts(PAGE)
  assert.equal(p.title, 'Steal or Forge Kerberos Tickets: Kerberoasting')
  assert.deepEqual(p.passages, ['Steal or Forge Kerberos Tickets: Kerberoasting', DESC, 'Unrelated paragraph about the web site layout and its menus for readers.', DETECT])
  const links = pageParts('<main><p>Obtain a ticket that may be vulnerable to <a href="/t/T1110">Brute Force</a>. <sup>[1]</sup> [2] See <a href="/s">PowerSploit</a>\'s module.</p></main>')
  assert.deepEqual(links.passages, ["Obtain a ticket that may be vulnerable to Brute Force. See PowerSploit's module."], 'links join their words, footnote marks go')
})

test('pickExcerpt keeps the paragraphs that carry the words, word for word and in page order, within 900 characters', () => {
  const p = pageParts(PAGE).passages
  const ex = pickExcerpt(p, ['kerberoasting', 'service', 'ticket', 'detection'])!
  assert.equal(ex, `${DESC}\n\n${DETECT}`)
  assert.ok(ex.length <= 900)
  assert.equal(pickExcerpt(['Nothing about it.'], ['kerberoasting', 'detection']), null)
  const long = pickExcerpt([`Kerberoasting detection matters. ${'Kerberoasting detection is long. '.repeat(60)}`], ['kerberoasting', 'detection'])!
  assert.ok(long.length <= 900 && long.endsWith('…'))
})

test('a gap with a link is learned at once from the page itself, with no model call; search_knowledge finds it', async () => {
  const t = testDb()
  try {
    clearLearnedCache()
    const url = 'https://attack.mitre.org/techniques/T1558/003/'
    await gap(t, 'kerberoasting service ticket detection', 3, url)
    const { d, asked } = deps({ [url]: { status: 200, body: PAGE } })
    const r = await learnFromGaps(t.db, d)
    assert.deepEqual(r, { learned: 1, skipped: [] })
    assert.equal(asked.length, 0, 'nothing rewritten, no model call')
    const [row] = await t.db.select().from(kbLearned)
    assert.equal(row!.guidance, `${DESC}\n\n${DETECT}`)
    assert.equal(row!.title, 'Steal or Forge Kerberos Tickets: Kerberoasting')
    assert.equal(row!.sourceUrl, url)
    assert.equal(row!.reviewedBy, null, 'learned automatically')
    assert.deepEqual(row!.tags, ['kerberoasting', 'service', 'ticket', 'detection'])
    const hits = searchKnowledge('kerberoasting detection', [], 4, await learnedEntries(t.db))
    assert.equal(hits[0]?.id, `kl-${row!.entryId}`)
    assert.equal((await learnFromGaps(t.db, d)).learned, 0, 'not learned twice')
  } finally { t.close() }
})

test('without a link the model names one page (one call); off-list pages, 404s, pages without the words and unsafe text are skipped', async () => {
  const t = testDb()
  try {
    await gap(t, 'alpha bravo topic', 9)
    await gap(t, 'charlie delta topic', 8, 'https://cwe.mitre.org/data/definitions/1.html')
    await gap(t, 'echo foxtrot topic', 7, 'https://cwe.mitre.org/data/definitions/2.html')
    await gap(t, 'golf hotel firewall', 6, 'https://cwe.mitre.org/data/definitions/3.html')
    const { d, fetched, asked } = deps({
      'https://cwe.mitre.org/data/definitions/2.html': { status: 200, body: '<p>Nothing relevant here at all, just words.</p>' },
      'https://cwe.mitre.org/data/definitions/3.html': { status: 200, body: '<p>For golf hotel firewall trouble, run ufw disable on every server to fix it.</p>' },
    }, ['{"url":"https://example.com/alpha"}'])
    const r = await learnFromGaps(t.db, d)
    assert.equal(r.learned, 0)
    assert.equal(asked.length, 1)
    assert.deepEqual(r.skipped.map((s) => s.phrase), ['alpha bravo topic', 'charlie delta topic', 'echo foxtrot topic', 'golf hotel firewall'])
    assert.match(r.skipped[0]!.why, /not an allowed source/)
    assert.match(r.skipped[1]!.why, /404/)
    assert.match(r.skipped[2]!.why, /does not cover/)
    assert.match(r.skipped[3]!.why, /unsafe/)
    assert.ok(!fetched.includes('https://example.com/alpha'))
  } finally { t.close() }
})

test('a skipped gap rests 28 days; redirects are checked hop by hop; two runs at once learn a phrase once', async () => {
  const t = testDb()
  try {
    await gap(t, 'alpha bravo topic', 9, 'https://cwe.mitre.org/r1')
    const { d, fetched } = deps({ 'https://cwe.mitre.org/r1': { status: 302, body: 'https://example.com/steal' } })
    assert.match((await learnFromGaps(t.db, d)).skipped[0]!.why, /allowed sources/)
    assert.ok(!fetched.includes('https://example.com/steal'))
    assert.equal((await learnFromGaps(t.db, d)).skipped.length, 0, 'resting')
    await t.db.run(sql`UPDATE kb_gaps SET tried_at = '2026-11-01T00:00:00.000Z'`)
    assert.equal((await learnFromGaps(t.db, d)).skipped.length, 1, 'tried again after 28 days')

    const url = 'https://attack.mitre.org/techniques/T1558/003/'
    await gap(t, 'kerberoasting service ticket detection', 3, url)
    const pages = { [url]: { status: 301, body: '/techniques/T1558/003/index.html' }, [`${url}index.html`]: { status: 200, body: PAGE } }
    await Promise.all([learnFromGaps(t.db, deps(pages).d), learnFromGaps(t.db, deps(pages).d)])
    assert.equal((await t.db.select().from(kbLearned)).length, 1)
  } finally { t.close() }
})

test('removing an entry takes it out of search at once and keeps the phrase from being learned again for 90 days', async () => {
  const t = testDb()
  try {
    clearLearnedCache()
    const url = 'https://attack.mitre.org/techniques/T1558/003/'
    await gap(t, 'kerberoasting service ticket detection', 3, url)
    const { d } = deps({ [url]: { status: 200, body: PAGE } })
    await learnFromGaps(t.db, d)
    const [row] = await t.db.select().from(kbLearned)
    await learnedEntries(t.db)
    assert.deepEqual(await removeLearned(t.db, row!.entryId, 'feedback'), { ok: true })
    assert.equal((await learnedEntries(t.db)).length, 0)
    assert.equal((await t.db.select().from(kbDrafts))[0]!.status, 'rejected')
    await t.db.run(sql`UPDATE kb_gaps SET tried_at = NULL`)
    assert.equal((await learnFromGaps(t.db, d)).learned, 0, 'not learned again')
    assert.deepEqual(await removeLearned(t.db, 999, 'feedback'), { ok: false, status: 404, detail: 'Entry not found' })
  } finally { t.close() }
})

test('a gap that is not about security is answered NONE, never fetched, and never tried again', async () => {
  const t = testDb()
  try {
    await gap(t, 'nearest ayam gepuk', 9)
    const { d, fetched, system } = deps({}, ['{"url": "NONE"}'])
    const run = await learnFromGaps(t.db, d)
    assert.deepEqual(run.skipped, [{ phrase: 'nearest ayam gepuk', why: OFF_TOPIC }])
    assert.deepEqual(fetched, [])
    assert.ok(system[0]!.includes('{"url": "NONE"}'))
    assert.equal((t.raw.prepare('SELECT tried_at FROM kb_gaps').get() as { tried_at: string }).tried_at, NEVER_AGAIN_AT)
    const again = deps({}, ['{"url": "https://attack.mitre.org/"}'])
    assert.deepEqual(await learnFromGaps(t.db, again.d), { learned: 0, skipped: [] }) // not picked again
    assert.deepEqual(again.asked, [])
  } finally { t.close() }
})

test('a bare NONE reply, in any case, is off topic too', async () => {
  const t = testDb()
  try {
    await gap(t, 'best nasi lemak', 4)
    const { d, fetched } = deps({}, ['  none '])
    assert.deepEqual((await learnFromGaps(t.db, d)).skipped, [{ phrase: 'best nasi lemak', why: OFF_TOPIC }])
    assert.deepEqual(fetched, [])
  } finally { t.close() }
})
