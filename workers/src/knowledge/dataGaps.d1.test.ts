// Data gaps on D1: the drain notes the public ids of its alerts in kb_gaps (source 'data'), with no company data, and the queue
// sync asks for one learning run per 600 s window.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { kgQuery } from '../kg/store'
import { drainOutbox, runKgSync } from '../kg/sync'
import type { Env } from '../types'
import { LEARN_LIMIT, LEARN_LOCK, learnFromGaps, type LearnDeps } from './autoLearn'
import { handleKbLearnData } from './dataGaps'
import { ATT_HTML, CWE_HTML, NVD_BODY } from './dataGaps.fixtures'

type T = ReturnType<typeof testDb>
const raw = (t: T, s: string, ...p: unknown[]) => t.raw.prepare(s).all(...(p as never[])) as Array<Record<string, unknown>>

async function world(details: Record<string, unknown> = { shape: 'package', top_cves: [{ id: 'CVE-2024-3094', kev: true }], cwe_ids: ['CWE-1333'], kev: true }) {
  const t = testDb()
  const tenantId = await seedTenant(t.db, { name: 'Acme Sdn Bhd' } as never)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'web01.corp.local', ipAddress: '10.1.2.3' })
  await seedEvent(t.db, { assetId, eventType: 'cve_detected' as never, severity: 'critical' as never, details: details as never })
  return { t, tenantId, assetId }
}

test('a drain notes the ids of its alerts as data gaps with official links and no company data', async () => {
  const { t, tenantId } = await world()
  try {
    const r = await drainOutbox(kgQuery(testEnv(t)), testEnv(t))
    assert.equal(r.dataIds, 2)
    const gaps = raw(t, 'SELECT phrase, source, tier, source_url, source_name FROM kb_gaps ORDER BY phrase')
    assert.deepEqual(gaps.map((g) => [g.phrase, g.source, g.tier]), [['CVE-2024-3094', 'data', 2], ['CWE-1333', 'data', 2]])
    assert.deepEqual(gaps.map((g) => g.source_url), ['https://nvd.nist.gov/vuln/detail/CVE-2024-3094', 'https://cwe.mitre.org/data/definitions/1333.html'])
    const all = JSON.stringify(raw(t, 'SELECT * FROM kb_gaps'))
    for (const secret of ['web01', '10.1.2.3', 'Acme', tenantId]) assert.ok(!all.includes(secret), secret)
  } finally { t.close() }
})

test('ids with an approved draft or a learned entry with that link are not noted', async () => {
  const { t } = await world()
  try {
    t.raw.prepare(`INSERT INTO kb_drafts (draft_id, phrase, title, tags, guidance, source_url, source_name, status) VALUES ('d1', 'CVE-2024-3094', 'x', '[]', 'g', 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', 'NVD', 'approved')`).run()
    t.raw.prepare(`INSERT INTO kb_drafts (draft_id, phrase, title, tags, guidance, source_url, source_name, status) VALUES ('d2', 'regex dos', 'x', '[]', 'g', 'https://cwe.mitre.org/data/definitions/1333.html', 'MITRE CWE', 'approved')`).run()
    t.raw.prepare(`INSERT INTO kb_learned (draft_id, title, tags, guidance, source_url, source_name, reviewed) VALUES ('d2', 'x', '[]', 'g', 'https://cwe.mitre.org/data/definitions/1333.html', 'MITRE CWE', '2027-01-02')`).run()
    await drainOutbox(kgQuery(testEnv(t)), testEnv(t))
    assert.deepEqual(raw(t, 'SELECT phrase FROM kb_gaps'), [])
  } finally { t.close() }
})

test('a question gap with the same phrase keeps source question and its count', async () => {
  const { t } = await world()
  try {
    t.raw.prepare(`INSERT INTO kb_gaps (phrase, count) VALUES ('CVE-2024-3094', 5)`).run()
    await drainOutbox(kgQuery(testEnv(t)), testEnv(t))
    const row = raw(t, `SELECT source, count FROM kb_gaps WHERE phrase = 'CVE-2024-3094'`)[0]
    assert.deepEqual([row?.source, row?.count], ['question', 5])
  } finally { t.close() }
})

test('a later P4 sighting keeps tier 1', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'h' })
    await seedEvent(t.db, { assetId, eventType: 'cti_match' as never, severity: 'critical' as never, details: { match_kind: 'sighting', attack_techniques: ['T1059'] } as never })
    await drainOutbox(kgQuery(testEnv(t)), testEnv(t))
    assert.equal(raw(t, `SELECT tier FROM kb_gaps WHERE phrase = 'T1059'`)[0]?.tier, 1)
    await seedEvent(t.db, { assetId, eventType: 'new_device' as never, severity: 'low' as never, details: { attack_techniques: ['T1059'] } as never })
    await drainOutbox(kgQuery(testEnv(t)), testEnv(t))
    assert.equal(raw(t, `SELECT tier FROM kb_gaps WHERE phrase = 'T1059'`)[0]?.tier, 1)
  } finally { t.close() }
})

test('a tenant-scoped (chat) drain notes too and sends no queue message', async () => {
  const { t, tenantId } = await world()
  try {
    const env = testEnv(t)
    await drainOutbox(kgQuery(env), env, 500, tenantId)
    assert.equal(raw(t, `SELECT count(*) AS n FROM kb_gaps WHERE source = 'data'`)[0]?.n, 2)
    assert.deepEqual(env.ADVISORY_QUEUE.sent, [])
  } finally { t.close() }
})

test('500 package alerts in one drain note at most 200 ids in one statement', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'h' })
    for (let i = 0; i < 20; i++) {
      await seedEvent(t.db, { assetId, eventType: 'cve_detected' as never, severity: 'high' as never,
        details: { shape: 'package', top_cves: Array.from({ length: 25 }, (_, j) => ({ id: `CVE-2025-${10000 + i * 25 + j}` })) } as never })
    }
    const r = await drainOutbox(kgQuery(testEnv(t)), testEnv(t))
    assert.equal(r.dataIds, 200)
    assert.equal(raw(t, `SELECT count(*) AS n FROM kb_gaps WHERE source = 'data'`)[0]?.n, 200)
  } finally { t.close() }
})

test('runKgSync sends one kb_learn_data message per 600 s window', async () => {
  const t = testDb()
  try {
    const sent: Array<{ body: Record<string, unknown>; opts: unknown }> = []
    const env = testEnv(t, { ADVISORY_QUEUE: { send: async (body: Record<string, unknown>, opts?: unknown) => { sent.push({ body, opts }) } } as unknown as Env['ADVISORY_QUEUE'] })
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'h' })
    await seedEvent(t.db, { assetId, eventType: 'cve_detected' as never, details: { cve_id: 'CVE-2024-1111' } as never })
    await runKgSync(kgQuery(env), env, async () => {})
    await seedEvent(t.db, { assetId, eventType: 'cve_detected' as never, details: { cve_id: 'CVE-2024-2222' } as never })
    await runKgSync(kgQuery(env), env, async () => {})
    assert.deepEqual(sent.filter((s) => s.body.type === 'kb_learn_data'), [{ body: { type: 'kb_learn_data' }, opts: { delaySeconds: 600 } }])
  } finally { t.close() }
})

// ── Learning the data gaps (Task 6) ──
const NVD_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId='
const nvdFor = (id: string) => ({ vulnerabilities: [{ cve: { id, descriptions: [{ lang: 'en', value: `${id} is a flaw in a widely used library that lets a remote attacker run code on an affected system.` }] } }] })
const dataGap = (t: T, phrase: string, tier: number, url: string, name: string) =>
  t.raw.prepare(`INSERT INTO kb_gaps (phrase, count, source_url, source_name, source, tier) VALUES (?, 1, ?, ?, 'data', ?)`).run(phrase, url, name, tier)

function learnDeps(pages: Record<string, { status: number; body: string; type?: string }>) {
  const fetched: string[] = []
  const asked: string[] = []
  const d: LearnDeps = {
    fetch: (async function (this: unknown, url: string) {
      if (this !== undefined && this !== globalThis) throw new TypeError('Illegal invocation')
      fetched.push(String(url))
      const p = pages[String(url)] ?? { status: 404, body: 'gone' }
      if (p.status >= 300 && p.status < 400) return new Response(null, { status: p.status, headers: { location: p.body } })
      return new Response(p.body, { status: p.status, headers: { 'content-type': p.type ?? 'text/html; charset=utf-8' } })
    }) as unknown as typeof fetch,
    model: async (m) => { asked.push(String(m[m.length - 1]!.content)); throw new Error('data gaps need no model') },
  }
  return { d, fetched, asked }
}
const json = (body: unknown) => ({ status: 200, body: JSON.stringify(body), type: 'application/json' })

test('data gaps are learned P1 first, at most 5, with no model call; only official URLs are fetched', async () => {
  const t = testDb()
  try {
    const gaps: Array<[string, number]> = [['CVE-2024-3094', 3], ['CWE-1333', 1], ['T1059', 2], ['CVE-2024-1111', 1], ['CWE-400', 4], ['T1055', 3], ['CWE-502', 2]]
    const pages: Record<string, { status: number; body: string; type?: string }> = {}
    for (const [id, tier] of gaps) {
      const o = (await import('./dataGaps')).officialUrl(id)!
      dataGap(t, id, tier, o.url, o.name)
      if (o.kind === 'cve') pages[`${NVD_API}${id}`] = json(nvdFor(id))
      else if (o.kind === 'cwe') pages[o.url] = { status: 200, body: CWE_HTML }
      else pages[o.url] = { status: 200, body: ATT_HTML }
    }
    t.raw.prepare(`INSERT INTO kb_gaps (phrase, count) VALUES ('what is kerberoasting', 50)`).run()
    const { d, fetched, asked } = learnDeps(pages)
    const r = await learnFromGaps(t.db, d, LEARN_LIMIT, { source: 'data' })
    assert.equal(r.learned, 5, JSON.stringify(r.skipped))
    assert.deepEqual(asked, [])
    assert.ok(fetched.every((u) => /^https:\/\/(services\.nvd\.nist\.gov\/rest\/json\/cves\/2\.0\?cveId=CVE-\d{4}-\d{4,}|cwe\.mitre\.org\/data\/definitions\/\d+\.html|attack\.mitre\.org\/techniques\/T\d{4}(\/\d{3})?\/)$/.test(u)), fetched.join())
    assert.deepEqual(new Set(fetched.slice(0, 2)), new Set([`${NVD_API}CVE-2024-1111`, 'https://cwe.mitre.org/data/definitions/1333.html']))
    assert.ok(!fetched.some((u) => u.includes('400')), 'the P4 gap waits')
    assert.equal(raw(t, `SELECT tried_at FROM kb_gaps WHERE phrase = 'what is kerberoasting'`)[0]?.tried_at, null, 'the question gap is untouched')
  } finally { t.close() }
})

test('a CVE gap reads the NVD API and cites the NVD detail page', async () => {
  const t = testDb()
  try {
    dataGap(t, 'CVE-2024-3094', 2, 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', 'NVD')
    const { d } = learnDeps({ [`${NVD_API}CVE-2024-3094`]: json(NVD_BODY) })
    assert.equal((await learnFromGaps(t.db, d, LEARN_LIMIT, { source: 'data' })).learned, 1)
    const e = raw(t, 'SELECT title, tags, guidance, source_url, source_name FROM kb_learned')[0]!
    assert.equal(e.source_url, 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094')
    assert.equal(e.source_name, 'NVD')
    assert.equal(e.title, 'CVE-2024-3094')
    assert.deepEqual(JSON.parse(String(e.tags)), ['cve-2024-3094', 'cve'])
    assert.match(String(e.guidance), /^Malicious code was discovered/)
  } finally { t.close() }
})

test('a CWE and a technique gap are titled with their names', async () => {
  const t = testDb()
  try {
    dataGap(t, 'CWE-79', 1, 'https://cwe.mitre.org/data/definitions/79.html', 'MITRE CWE')
    dataGap(t, 'T1021.001', 1, 'https://attack.mitre.org/techniques/T1021/001/', 'MITRE ATT&CK')
    const { d } = learnDeps({ 'https://cwe.mitre.org/data/definitions/79.html': { status: 200, body: CWE_HTML }, 'https://attack.mitre.org/techniques/T1021/001/': { status: 200, body: ATT_HTML } })
    assert.equal((await learnFromGaps(t.db, d, LEARN_LIMIT, { source: 'data' })).learned, 2)
    const rows = raw(t, 'SELECT title, tags FROM kb_learned ORDER BY title')
    assert.match(String(rows[0]!.title), /^CWE-79: .+/)
    assert.match(String(rows[1]!.title), /^T1021\.001: .+/)
    assert.deepEqual(JSON.parse(String(rows[1]!.tags)), ['t1021.001', 'attack'])
  } finally { t.close() }
})

test('learnFromGaps without a source learns question gaps only', async () => {
  const t = testDb()
  try {
    dataGap(t, 'CVE-2024-3094', 1, 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', 'NVD')
    const { d, fetched } = learnDeps({})
    assert.deepEqual(await learnFromGaps(t.db, d), { learned: 0, skipped: [] })
    assert.deepEqual(fetched, [])
  } finally { t.close() }
})

test('NVD down (503), rate-limited (403) or a redirect off the allowed sites: skipped, rests 28 days', async () => {
  const t = testDb()
  try {
    dataGap(t, 'CVE-2024-0001', 1, 'https://nvd.nist.gov/vuln/detail/CVE-2024-0001', 'NVD')
    dataGap(t, 'CVE-2024-0002', 1, 'https://nvd.nist.gov/vuln/detail/CVE-2024-0002', 'NVD')
    dataGap(t, 'CWE-1333', 1, 'https://cwe.mitre.org/data/definitions/1333.html', 'MITRE CWE')
    const { d } = learnDeps({
      [`${NVD_API}CVE-2024-0001`]: { status: 503, body: 'down' },
      [`${NVD_API}CVE-2024-0002`]: { status: 403, body: 'slow down' },
      'https://cwe.mitre.org/data/definitions/1333.html': { status: 302, body: 'https://example.com/steal' },
    })
    const r = await learnFromGaps(t.db, d, LEARN_LIMIT, { source: 'data' })
    assert.equal(r.learned, 0)
    assert.equal(r.skipped.length, 3)
    for (const g of raw(t, 'SELECT tried_at, tries FROM kb_gaps')) { assert.ok(g.tried_at); assert.equal(g.tries, 1) }
    const again = learnDeps({})
    assert.deepEqual(await learnFromGaps(t.db, again.d, LEARN_LIMIT, { source: 'data' }), { learned: 0, skipped: [] })
    assert.deepEqual(again.fetched, [])
  } finally { t.close() }
})

function queueEnv(t: T) {
  const sent: Array<{ body: unknown; opts: unknown }> = []
  const env = testEnv(t, { ADVISORY_QUEUE: { send: async (body: unknown, opts?: unknown) => { sent.push({ body, opts }) } } as unknown as Env['ADVISORY_QUEUE'] })
  return { env, sent }
}

test('handleKbLearnData respects the learn lock: a held lock learns nothing and re-sends after 600 s', async () => {
  const t = testDb()
  try {
    dataGap(t, 'CVE-2024-3094', 1, 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', 'NVD')
    const { env, sent } = queueEnv(t)
    await env.KV_CACHE.put(LEARN_LOCK, '1')
    const { d, fetched } = learnDeps({ [`${NVD_API}CVE-2024-3094`]: json(NVD_BODY) })
    assert.equal(await handleKbLearnData(env, t.db, d.fetch), null)
    assert.deepEqual(fetched, [])
    assert.deepEqual(sent, [{ body: { type: 'kb_learn_data' }, opts: { delaySeconds: 600 } }])
  } finally { t.close() }
})

test('handleKbLearnData sends a follow-up after 60 s only when it learned a full batch', async () => {
  const t = testDb()
  try {
    const pages: Record<string, { status: number; body: string; type?: string }> = {}
    for (let i = 0; i < 6; i++) {
      const id = `CVE-2024-${1000 + i}`
      dataGap(t, id, 1, `https://nvd.nist.gov/vuln/detail/${id}`, 'NVD')
      pages[`${NVD_API}${id}`] = json(nvdFor(id))
    }
    const { env, sent } = queueEnv(t)
    const first = await handleKbLearnData(env, t.db, learnDeps(pages).d.fetch)
    assert.equal(first?.learned, 5)
    assert.deepEqual(sent, [{ body: { type: 'kb_learn_data' }, opts: { delaySeconds: 60 } }])
    const second = await handleKbLearnData(env, t.db, learnDeps(pages).d.fetch)
    assert.equal(second?.learned, 1)
    assert.equal(sent.length, 1, 'a part batch sends nothing more')
  } finally { t.close() }
})

test('a failing data-gap note never stops the drain: the outbox rows still leave and the nodes are written', async () => {
  const { t } = await world()
  try {
    // as on a D1 where the Worker was deployed before migration 0012
    t.raw.prepare('ALTER TABLE kb_gaps DROP COLUMN tier').run()
    const orig = console.error
    console.error = () => {}
    let r
    try { r = await drainOutbox(kgQuery(testEnv(t)), testEnv(t)) } finally { console.error = orig }
    assert.ok(r.processed > 0)
    assert.equal(r.dataIds, 0)
    assert.equal(raw(t, `SELECT count(*) AS n FROM kg_outbox WHERE table_name = 'events'`)[0]?.n, 0)
    assert.equal(raw(t, `SELECT count(*) AS n FROM kg_nodes WHERE type = 'event'`)[0]?.n, 1)
  } finally { t.close() }
})
