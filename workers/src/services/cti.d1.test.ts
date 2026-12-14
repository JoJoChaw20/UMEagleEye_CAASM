// The CTI feeds on D1: services/cti.ts (feed upserts, KEV, warninglist re-check, the nightly chain), services/mycert.ts and
// services/epss.ts. Expected values come from the Postgres SQL of 27cd9d1 (jsonb_to_recordset upserts, ON CONFLICT ... GREATEST,
// CTEs of saveMycertAdvisory, make_interval, bool_or).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { assetAddresses, ctiIndicators, cveFindings, events, eventCtiIndicators, tiEvents } from '../db/schema.d1'
import {
  BATCH_SIZE, batchUpsert, ingestKev, ingestThreatFox, planUpsertChunks, reflagWarninglists, runIngestStep,
} from './cti'
import { MYCERT_PER_RUN, ingestMycert, saveMycertAdvisory } from './mycert'
import { EPSS_MAX_PER_RUN, refreshEpss } from './epss'
import { KEV_SOURCE } from './threatIntel'
import type { MycertAdvisory } from '../lib/mycert'

// the feeds log what they load; the tests read the results, not the log
before(() => { mock.method(console, 'log', () => {}); mock.method(console, 'warn', () => {}) })
after(() => { mock.restoreAll() })

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - DAY * days)
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const all = (t: ReturnType<typeof testDb>) => t.db.select().from(ctiIndicators)
type Row = Parameters<typeof batchUpsert>[1][number]

function fakeKv() {
  const m = new Map<string, string>()
  return { m, get: async (k: string, type?: string) => { const v = m.get(k); return v === undefined ? null : type === 'json' ? JSON.parse(v) : v }, put: async (k: string, v: string) => { m.set(k, v) } }
}
function stubFetch(answer: (url: string, init?: RequestInit) => unknown) {
  const real = globalThis.fetch
  const urls: string[] = []
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    urls.push(String(url))
    const a = answer(String(url), init)
    return a instanceof Response ? a : new Response(typeof a === 'string' ? a : JSON.stringify(a))
  }) as typeof fetch
  return { urls, restore: () => { globalThis.fetch = real } }
}

const feedRow = (i: number, over: Partial<Row> = {}): Row => ({
  source: 'ThreatFox', indicatorType: i % 3 === 0 ? 'domain' : i % 3 === 1 ? 'ip' : 'url',
  value: i % 3 === 0 ? `bad${i}.example` : i % 3 === 1 ? `45.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}` : `http://x${i}.example/p/${i}`,
  confidenceScore: '0.75', malwareFamily: 'Emotet', attackSoftware: 'S0367', attackTechniques: ['T1071', 'T1566.001'], lastSeen: new Date(), ...over,
})

test('CTI import of 5,000 indicators uses at most 100 parameters per statement and stays under 1000 statements', async () => {
  const t = testDb()     // guardD1 throws for a statement over 100 bound parameters or 100 KB of SQL
  try {
    const rows = Array.from({ length: 5000 }, (_, i) => feedRow(i))
    const before = t.stats.statements
    await batchUpsert(t.db, rows)
    const used = t.stats.statements - before
    assert.ok(used < 1000, `${used} statements`)
    assert.equal(used, 10, '5,000 rows at 500 a statement')
    assert.equal((await all(t)).length, 5000)
    const [sample] = await t.db.select().from(ctiIndicators).where(eq(ctiIndicators.value, 'bad0.example'))
    assert.deepEqual([sample!.source, sample!.indicatorType, sample!.confidenceScore, sample!.malwareFamily, sample!.attackSoftware, sample!.attackTechniques, sample!.toIds, sample!.warning, sample!.tiEventId],
      ['ThreatFox', 'domain', '0.75', 'Emotet', 'S0367', ['T1071', 'T1566.001'], true, null, null])
    assert.ok(sample!.lastSeen instanceof Date && sample!.firstSeen instanceof Date)
    // a second pull of the same 5,000: upserts, same statement count, no new rows
    const again = t.stats.statements
    await batchUpsert(t.db, rows)
    assert.equal(t.stats.statements - again, 10)
    assert.equal((await all(t)).length, 5000)
    // a day's largest pull (ThreatFox's 7 days, about 17k rows, plus KEV): still far under 1000 statements
    const big = Array.from({ length: 20_000 }, (_, i) => feedRow(10_000 + i))
    const start = t.stats.statements
    await batchUpsert(t.db, big)
    assert.ok(t.stats.statements - start <= 50, `${t.stats.statements - start} statements for 20,000 rows`)
    assert.equal((await all(t)).length, 25_000)
  } finally { t.close() }
})

test('feed upsert: one row per value (last wins), values over 512 characters skipped, source and confidence rules of ON CONFLICT', async () => {
  const t = testDb()
  const log = catchErrors()
  try {
    const d = t.db
    assert.equal(BATCH_SIZE, 4000)
    assert.deepEqual(planUpsertChunks([{ value: 'a' }, { value: 'b' }, { value: 'a' }], 10), [[{ value: 'a' }, { value: 'b' }]])
    await batchUpsert(d, [])
    assert.equal((await all(t)).length, 0)
    await d.insert(ctiIndicators).values([
      { source: 'URLhaus', indicatorType: 'ip', value: '45.1.1.1', confidenceScore: '0.30', malwareFamily: 'Old', attackSoftware: 'S0001' },     // a retired feed's row
      { source: 'OTHER', indicatorType: 'ip', value: '45.1.1.2', confidenceScore: '0.80', malwareFamily: 'Keep', attackSoftware: 'S0002', attackTechniques: ['T1001'] },
      { source: 'OTHER', indicatorType: 'ip', value: '45.1.1.3', confidenceScore: '0.20' },
      { source: 'OTHER', indicatorType: 'ip', value: '45.1.1.4', confidenceScore: null },
      { source: 'ThreatFox', indicatorType: 'ip', value: '45.1.1.5', confidenceScore: '0.90', warning: 'cdn' },
    ])
    await d.insert(ctiIndicators).values({ source: 'Event: x', indicatorType: 'ip', value: '45.1.1.1', tiEventId: (await d.insert(tiEvents).values({ title: 't' }).returning())[0]!.tiEventId })
    const long = 'x'.repeat(513)
    await batchUpsert(d, [
      { source: 'ThreatFox', indicatorType: 'ip', value: '45.1.1.1', confidenceScore: '0.60', lastSeen: ago(0) },
      { source: 'ThreatFox', indicatorType: 'ip', value: '45.1.1.2', confidenceScore: '0.50', malwareFamily: null, lastSeen: ago(0) },
      { source: 'ThreatFox', indicatorType: 'ip', value: '45.1.1.3', confidenceScore: '0.70', malwareFamily: 'New', attackSoftware: null, attackTechniques: ['T1071'], lastSeen: ago(0) },
      { source: 'ThreatFox', indicatorType: 'ip', value: '45.1.1.4', confidenceScore: '0.40', lastSeen: ago(0) },
      { source: 'ThreatFox', indicatorType: 'ip', value: '45.1.1.5', confidenceScore: null, warning: null, lastSeen: ago(0) },
      { source: 'ThreatFox', indicatorType: 'domain', value: 'dup.example', confidenceScore: '0.10' },
      { source: 'ThreatFox', indicatorType: 'domain', value: 'dup.example', confidenceScore: '0.20' },
      { source: 'ThreatFox', indicatorType: 'domain', value: long },
    ])
    const by = Object.fromEntries((await all(t)).filter((r) => !r.tiEventId).map((r) => [r.value, r]))
    assert.equal(by[long], undefined, 'too long: skipped')
    assert.equal(by['dup.example']!.confidenceScore, '0.20', 'the last one wins')
    // a retired feed's row becomes this feed's: source and confidence replaced, family and software taken
    assert.deepEqual([by['45.1.1.1']!.source, by['45.1.1.1']!.confidenceScore, by['45.1.1.1']!.malwareFamily, by['45.1.1.1']!.attackSoftware], ['ThreatFox', '0.60', 'Old', 'S0001'], 'no family from this feed: the stored one stays')
    // another feed's row keeps its source, confidence only goes up; a feed that names no family keeps the stored one
    assert.deepEqual([by['45.1.1.2']!.source, by['45.1.1.2']!.confidenceScore, by['45.1.1.2']!.malwareFamily, by['45.1.1.2']!.attackSoftware, by['45.1.1.2']!.attackTechniques],
      ['OTHER', '0.80', 'Keep', 'S0002', ['T1001']])
    assert.deepEqual([by['45.1.1.3']!.confidenceScore, by['45.1.1.3']!.malwareFamily, by['45.1.1.3']!.attackSoftware, by['45.1.1.3']!.attackTechniques], ['0.70', 'New', null, ['T1071']])
    assert.equal(by['45.1.1.4']!.confidenceScore, '0.40', 'no stored confidence: this one (GREATEST ignores NULL)')
    assert.equal(by['45.1.1.5']!.confidenceScore, null, 'same feed: its own latest (empty) confidence replaces the stored one')
    assert.equal(by['45.1.1.5']!.warning, null, 'the warning follows the latest pull')
    assert.match(by['45.1.1.1']!.lastSeen.toISOString(), ISO)
    // the event attribute of the same value was a separate row and is untouched
    assert.equal((await all(t)).filter((r) => r.value === '45.1.1.1').length, 2)
    assert.deepEqual(log.messages, [])
  } finally { log.restore(); t.close() }
})

test('ThreatFox pull: ports stripped, warninglisted and duplicate values left out, the count returned', async () => {
  const t = testDb()
  const f = stubFetch(() => ({
    query_status: 'ok', data: [
      { ioc: '45.9.9.9:443', ioc_type: 'ip:port', confidence_level: 90, malware: 'win.cobalt_strike', malware_printable: 'Cobalt Strike', threat_type: 'botnet_cc' },
      { ioc: '45.9.9.9', ioc_type: 'ip:port', confidence_level: 50 },
      { ioc: 'http://evil.example/a', ioc_type: 'url', confidence_level: 100, malware_printable: 'Unknown malware' },
      { ioc: 'github.com', ioc_type: 'domain', confidence_level: 100 },
      { ioc: '104.16.0.9', ioc_type: 'ip:port', confidence_level: 100 },
      { ioc: 'a'.repeat(64), ioc_type: 'sha256_hash', confidence_level: 80 },
      { ioc: 'x', ioc_type: 'unknown_type' },
    ],
  }))
  try {
    assert.equal(await ingestThreatFox(t.db, 'key'), 3)
    const rows = await all(t)
    assert.deepEqual(rows.map((r) => r.value).sort(), ['45.9.9.9', 'a'.repeat(64), 'http://evil.example/a'].sort())
    const cs = rows.find((r) => r.value === '45.9.9.9')!
    assert.deepEqual([cs.confidenceScore, cs.malwareFamily, cs.attackSoftware, cs.source], ['0.90', 'Cobalt Strike', 'S0154', 'ThreatFox'])
    assert.equal(f.urls.length, 1)
    assert.equal(await ingestThreatFox(t.db, 'key'), 3)
    assert.equal((await all(t)).length, 3)
  } finally { f.restore(); t.close() }
})

test('CISA KEV: valid ids only, once each, MITRE techniques, first_seen from dateAdded; a second pull keeps first_seen and moves last_seen', async () => {
  const t = testDb()
  const vulns = [
    { cveID: 'cve-2024-34102', dateAdded: '2024-07-26' }, { cveID: 'CVE-2024-34102' }, { cveID: 'not-a-cve' }, { cveID: 'CVE-1999-0001', dateAdded: 'garbage' }, {},
    ...Array.from({ length: 1800 }, (_, i) => ({ cveID: `CVE-2023-${String(10_000 + i).padStart(5, '0')}`, dateAdded: '2023-03-01' })),
  ]
  const f = stubFetch(() => ({ catalogVersion: '2026.12.01', vulnerabilities: vulns }))
  try {
    const before = t.stats.statements
    assert.equal(await ingestKev(t.db), 1802)
    assert.ok(t.stats.statements - before <= 6, `${t.stats.statements - before} statements for 1,802 CVEs`)
    const rows = await all(t)
    assert.equal(rows.length, 1802)
    const k = rows.find((r) => r.value === 'CVE-2024-34102')!
    assert.deepEqual([k.source, k.indicatorType, k.confidenceScore, k.toIds, k.tiEventId], [KEV_SOURCE, 'cve', '1.00', true, null])
    assert.equal(k.firstSeen.toISOString(), '2024-07-26T00:00:00.000Z')
    assert.ok((k.attackTechniques as string[]).includes('T1190'))
    assert.equal(rows.find((r) => r.value === 'CVE-1999-0001')!.attackTechniques, null)
    await t.raw.prepare("UPDATE cti_indicators SET last_seen = '2026-01-01T00:00:00.000Z', attack_techniques = NULL WHERE value = 'CVE-2024-34102'").run()
    assert.equal(await ingestKev(t.db), 1802)
    const again = (await all(t)).find((r) => r.value === 'CVE-2024-34102')!
    assert.equal(again.firstSeen.toISOString(), '2024-07-26T00:00:00.000Z')
    assert.ok(again.lastSeen.getTime() > Date.parse('2026-06-01'))
    assert.ok((again.attackTechniques as string[]).includes('T1190'))
  } finally { f.restore(); t.close() }
})

test('warninglist re-check marks stored values added to a list since: CDN addresses and URL hosts, top sites, gov.my / edu.my / mil.my', async () => {
  const t = testDb()
  try {
    const d = t.db
    const ins = (indicatorType: typeof ctiIndicators.$inferInsert['indicatorType'], value: string, over: Partial<typeof ctiIndicators.$inferInsert> = {}) =>
      d.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType, value, ...over })
    await ins('ip', '104.16.0.1')                                          // Cloudflare: cdn
    await ins('ip', '45.33.32.156')                                        // not on a list
    await ins('ip', '999.1.1.1')                                           // not an address
    await ins('ip', '2606:4700::1')                                        // IPv6: not read
    await ins('url', 'http://104.16.0.7/x.exe')                            // a URL on a CDN address: cdn
    await ins('url', 'http://104.16.0.8:8080')
    await ins('url', 'http://evil.example/104.16.0.9')                     // a named host
    await ins('url', 'http://45.33.32.156/x')                              // an address not on the list
    await ins('domain', 'google.com')                                      // a top site: top-domain
    await ins('domain', 'WWW.Google.com.')                                 // case, www and trailing dot folded
    await ins('domain', 'mail.google.com')                                 // only the exact site
    await ins('domain', 'jpn.gov.my')                                      // my-official-domain
    await ins('domain', 'EDU.MY.')                                         // not under: edu.my is the whole name? a second-level name itself
    await ins('domain', 'gov.my')
    await ins('domain', 'notgov.my')                                       // not a boundary
    await ins('domain', 'um.edu.my.evil.com')
    await ins('email', 'help@um.edu.my')                                   // an email: my-official-domain
    await ins('email', 'a@evil.com')
    await ins('url', 'https://hacked.gov.my/shell.php')                    // a URL keeps its path
    await ins('ip', '104.16.0.2', { warning: 'special-ip' })               // already marked: not changed
    assert.equal(await reflagWarninglists(d), 9)
    const w = Object.fromEntries((await all(t)).map((r) => [r.value, r.warning]))
    assert.deepEqual(w, {
      '104.16.0.1': 'cdn', '45.33.32.156': null, '999.1.1.1': null, '2606:4700::1': null,
      'http://104.16.0.7/x.exe': 'cdn', 'http://104.16.0.8:8080': 'cdn', 'http://evil.example/104.16.0.9': null, 'http://45.33.32.156/x': null,
      'google.com': 'top-domain', 'WWW.Google.com.': 'top-domain', 'mail.google.com': null,
      'jpn.gov.my': 'my-official-domain', 'EDU.MY.': 'my-official-domain', 'gov.my': 'my-official-domain', 'notgov.my': null, 'um.edu.my.evil.com': null,
      'help@um.edu.my': 'my-official-domain', 'a@evil.com': null, 'https://hacked.gov.my/shell.php': null, '104.16.0.2': 'special-ip',
    })
    assert.equal(await reflagWarninglists(d), 0)
  } finally { t.close() }
})

const page = (id: string, title: string, body: string, date = '11 Nov 2026') => `<html><body><div class="post-title"><h6 style="margin:0">${id}: MyCERT Advisory - ${title}</h6></div>
  <ul class="meta"><li><i class="fas fa-calendar-alt"></i>&nbsp;&nbsp;${date}</li><li><i class="fas fa-file"></i>&nbsp;&nbsp;Advisory</li>
  <li><i class="fa fa-tag"></i>&nbsp;&nbsp;outlook</li></ul><div class="post-cont" style="color:black;">${body}</div></body></html>`
const intro = (cve: string) => `<p><strong>1.0 Introduction</strong></p><p>A flaw tracked as ${cve} is being actively exploited in the wild. MyCERT rates this HIGH.</p>`

test('MyCERT: the nightly load stores new advisories as published platform events with their attributes, oldest first, none twice', async () => {
  const t = testDb()
  const items = [['MA-2002.122026', 'CVE-2026-200002'], ['MA-2001.122026', 'CVE-2026-200001'], ['MA-2000.122026', 'CVE-2026-200000']]
  const pages: Record<string, string> = {}
  const rss = `<rss><channel>${items.map(([id], i) => `<item><title>${id}: MyCERT Advisory - Flaw ${i}</title><description>Published date: 1${i} November 2026, 9:33 pm</description><link>https://example.test/a/${id}</link></item>`).join('')}</channel></rss>`
  for (const [id, cve] of items) pages[`https://example.test/a/${id}`] = page(id!, `Flaw ${id}`, intro(cve!))
  const fetchText = async (url: string) => url.includes('rss') ? rss : pages[url] ?? (() => { throw new Error('404') })()
  const seen: string[] = []
  try {
    const get = async (url: string) => { seen.push(url); return url === 'https://www.mycert.org.my/portal/feed' || !pages[url] ? rss : pages[url]! }
    const run = await ingestMycert(t.db, { fetchText: get, max: 2 })
    assert.deepEqual([run.listed, run.added, run.failed, run.stored], [3, 2, 0, 2])
    assert.deepEqual(run.knownIds.sort(), ['MA-2000.122026', 'MA-2001.122026'], 'the oldest first')
    const evs = await t.db.select().from(tiEvents)
    assert.equal(evs.length, 2)
    const e = evs.find((x) => x.externalId === 'MA-2000.122026')!
    assert.deepEqual([e.tenantId, e.status, e.distribution, e.origin, e.threatLevel], [null, 'published', 'platform', 'mycert', 'high'])
    assert.deepEqual(e.exploitedCves, ['CVE-2026-200000'])
    assert.ok(Array.isArray(e.tags) && (e.tags as string[]).includes('MyCERT'))
    assert.ok(e.publishedAt instanceof Date)
    assert.equal(typeof (e.sourceMeta as { url: string }).url, 'string')
    const attrs = await t.db.select().from(ctiIndicators).where(eq(ctiIndicators.tiEventId, e.tiEventId))
    assert.deepEqual(attrs.map((a) => [a.source, a.indicatorType, a.value, a.toIds, a.tenantId, a.warning]), [['MyCERT', 'cve', 'CVE-2026-200000', true, null, null]])
    // the next night: the rest, and the two stored are not fetched again
    seen.length = 0
    const next = await ingestMycert(t.db, { fetchText: get })
    assert.deepEqual([next.added, next.stored], [1, 3])
    assert.equal(seen.filter((u) => u.includes('MA-2000') || u.includes('MA-2001')).length, 0)
    assert.equal(MYCERT_PER_RUN, 15)
    assert.equal((await ingestMycert(t.db, { fetchText: get })).added, 0)
    await assert.rejects(ingestMycert(t.db, { fetchText: async () => '<rss></rss>' }), /held no advisories/)
  } finally { t.close() }
  void fetchText
})

test('saveMycertAdvisory upserts the event and its attributes, drops values MyCERT no longer lists, and returns the event id', async () => {
  const t = testDb()
  try {
    const d = t.db
    const adv = (over: Partial<MycertAdvisory> = {}): MycertAdvisory => ({
      id: 'MA-3000.122026', number: 3000, kind: 'alert', headline: 'Campaign', publishedAt: new Date('2026-12-01T00:00:00Z'), tags: ['phishing'],
      rating: 'high', summary: 'A campaign.', cves: ['CVE-2026-300000'], exploitedCves: ['CVE-2026-300000'], exploitedEvidence: { 'CVE-2026-300000': 'seen' },
      products: ['Outlook'], techniques: ['T1566'], iocs: [
        { type: 'ip', value: '45.7.7.7', toIds: true, comment: 'c2' }, { type: 'domain', value: 'github.com', toIds: true, comment: null },
        { type: 'url', value: 'http://evil.example/a,b"c{d}', toIds: false, comment: 'has , " { }' },
      ], ...over,
    })
    const id = await saveMycertAdvisory(d, adv(), null)
    assert.match(id!, /^[0-9a-f-]{36}$/)
    let attrs = await d.select().from(ctiIndicators).where(eq(ctiIndicators.tiEventId, id!))
    assert.deepEqual(attrs.map((a) => a.value).sort(), ['CVE-2026-300000', 'github.com', 'http://evil.example/a,b"c{d}', '45.7.7.7'].sort())
    const by = Object.fromEntries(attrs.map((a) => [a.value, a]))
    assert.deepEqual([by['github.com']!.warning, by['http://evil.example/a,b"c{d}']!.toIds, by['http://evil.example/a,b"c{d}']!.comment], ['well-known-domain', false, 'has , " { }'])
    assert.deepEqual(by['45.7.7.7']!.attackTechniques, ['T1566'])
    assert.equal(by['45.7.7.7']!.firstSeen.toISOString(), '2026-12-01T00:00:00.000Z')
    assert.match(by['CVE-2026-300000']!.comment!, /Exploited in the wild, per MyCERT: seen/)
    const [ev] = await d.select().from(tiEvents).where(eq(tiEvents.tiEventId, id!))
    assert.deepEqual([ev!.title, ev!.threatLevel, ev!.attackTechniques, ev!.exploitedCves], ['MyCERT MA-3000: Campaign', 'high', ['T1566'], ['CVE-2026-300000']])

    // MyCERT changes it: new title, one value gone, one changed, one new; a link to an alert on a dropped value goes with it
    const asset = await seedAsset(d, { tenantId: await seedTenant(d), hostname: 'h' })
    const alert = (await d.insert(events).values({ assetId: asset, eventType: 'cti_match', severity: 'high', details: {} }).returning())[0]!
    await d.insert(eventCtiIndicators).values({ eventId: alert.eventId, indicatorId: by['45.7.7.7']!.indicatorId })
    const id2 = await saveMycertAdvisory(d, adv({
      headline: 'Campaign (updated)', exploitedCves: [], techniques: [],
      iocs: [{ type: 'domain', value: 'github.com', toIds: false, comment: 'now off' }, { type: 'ip', value: '45.8.8.8', toIds: true, comment: null }],
    }), null)
    assert.equal(id2, id, 'the same event')
    attrs = await d.select().from(ctiIndicators).where(eq(ctiIndicators.tiEventId, id!))
    assert.deepEqual(attrs.map((a) => a.value).sort(), ['45.8.8.8', 'CVE-2026-300000', 'github.com'])
    assert.deepEqual(await d.select().from(eventCtiIndicators), [], 'the link to the dropped value cascaded')
    assert.deepEqual([attrs.find((a) => a.value === 'github.com')!.toIds, attrs.find((a) => a.value === 'github.com')!.comment], [false, 'now off'])
    assert.equal(attrs.find((a) => a.value === '45.8.8.8')!.attackTechniques, null)
    const [ev2] = await d.select().from(tiEvents).where(eq(tiEvents.tiEventId, id!))
    assert.deepEqual([ev2!.title, ev2!.exploitedCves, ev2!.attackTechniques], ['MyCERT MA-3000: Campaign (updated)', [], null])
    assert.equal((await d.select().from(tiEvents)).length, 1)
    // an advisory with no attributes at all clears the event's
    await saveMycertAdvisory(d, adv({ cves: [], exploitedCves: [], exploitedEvidence: {}, iocs: [] }), null)
    assert.equal((await d.select().from(ctiIndicators).where(eq(ctiIndicators.tiEventId, id!))).length, 0)
  } finally { t.close() }
})

test('EPSS: due CVEs ordered never-checked first, then oldest check, then CVSS; scores written for present findings only', async () => {
  const t = testDb()
  const asked: string[][] = []
  const f = stubFetch((url) => {
    const ids = new URL(url).searchParams.get('cve')!.split(',')
    asked.push(ids)
    return { data: ids.filter((i) => i !== 'CVE-2024-0005').map((cve) => ({ cve, epss: '0.97530' })) }
  })
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const asset = await seedAsset(d, { tenantId: tenant, hostname: 'h' })
    const [ev] = await d.insert(events).values({ assetId: asset, eventType: 'cve_detected', severity: 'high', details: {} }).returning()
    const fnd = (cveId: string, over: Partial<typeof cveFindings.$inferInsert>) => d.insert(cveFindings).values({ eventId: ev!.eventId, assetId: asset, cveId, packageName: `p-${cveId}`, severity: 'high', ...over })
    await fnd('CVE-2024-0001', { cvss: '5.0', epss: '0.1', epssCheckedAt: ago(10) })                  // stale: due, checked 10 days ago
    await fnd('CVE-2024-0002', { cvss: '9.0', epss: '0.1', epssCheckedAt: ago(20) })                  // stale and older: before 0001
    await fnd('CVE-2024-0003', { cvss: '3.0' })                                                        // never checked
    await fnd('CVE-2024-0004', { cvss: '9.8' })                                                        // never checked, higher CVSS: first
    await fnd('CVE-2024-0005', { cvss: '4.0', epss: '0.2', epssCheckedAt: ago(8) })                     // FIRST does not know it: gets 0
    await fnd('CVE-2024-0006', { cvss: '4.0', epss: '0.2', epssCheckedAt: ago(1) })                     // fresh: not due
    await fnd('GHSA-xxxx-1', { epss: null })                                                           // not a CVE id
    await fnd('CVE-2024-0008', {})                                                                     // never checked, CVSS 0 (the default; the column is NOT NULL on Neon too, so no NULL can come first): after 0003
    await fnd('CVE-2024-0007', { cvss: '4.0', fixedAt: new Date() })                                    // fixed: not present
    const r = await refreshEpss(d)
    assert.deepEqual(r, { updated: 6, waiting: 0 })
    assert.deepEqual(asked, [['CVE-2024-0004', 'CVE-2024-0003', 'CVE-2024-0008', 'CVE-2024-0002', 'CVE-2024-0001', 'CVE-2024-0005']])
    const got = Object.fromEntries((await d.select().from(cveFindings)).map((x) => [x.cveId, x]))
    assert.deepEqual([got['CVE-2024-0004']!.epss, got['CVE-2024-0005']!.epss, got['CVE-2024-0006']!.epss, got['CVE-2024-0007']!.epss], ['0.97530', '0.00000', '0.20000', null])
    assert.ok(got['CVE-2024-0004']!.epssCheckedAt instanceof Date)
    assert.equal(got['CVE-2024-0006']!.epssCheckedAt!.getTime() > Date.now() - 2 * DAY, true)
    assert.equal(got['CVE-2024-0007']!.epssCheckedAt, null)
    // everything fresh now: nothing to ask
    asked.length = 0
    assert.deepEqual(await refreshEpss(d), { updated: 0, waiting: 0 })
    assert.deepEqual(asked, [])
    // the cap: the query reads one row past it, so one waits
    await d.update(cveFindings).set({ epssCheckedAt: null })
    assert.deepEqual(await refreshEpss(d, 3), { updated: 3, waiting: 1 })
    assert.equal(EPSS_MAX_PER_RUN, 900)
  } finally { f.restore(); t.close() }
})

test('the nightly chain runs its steps on D1: MyCERT, KEV, EPSS, malicious packages, then the re-checks and matching', async () => {
  const t = testDb()
  const log = catchErrors()
  const kv = fakeKv()
  const f = stubFetch((url) => {
    if (url.includes('known_exploited')) return { catalogVersion: 'x', vulnerabilities: [{ cveID: 'CVE-2024-0001' }] }
    if (url.includes('first.org')) return { data: [{ cve: 'CVE-2024-0001', epss: '0.5' }] }
    if (url.includes('osv.dev')) return { results: [] }
    if (url.includes('threatfox')) return { query_status: 'ok', data: [{ ioc: '45.33.32.156', ioc_type: 'ip:port', confidence_level: 90 }] }
    return new Response('nope', { status: 500 })
  })
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const asset = await seedAsset(d, { tenantId: tenant, hostname: 'h', ipAddress: '45.33.32.156' })
    const ctx = { threatFox: 'k', fetchMycert: async () => '<rss></rss>' }
    assert.equal(await runIngestStep(d, kv as never, ctx, 'mycert'), 'kev')
    assert.equal(await runIngestStep(d, kv as never, ctx, 'kev'), 'threatfox')
    assert.equal(await runIngestStep(d, kv as never, ctx, 'threatfox'), 'epss')
    assert.equal(await runIngestStep(d, kv as never, ctx, 'epss'), 'malpkg')
    assert.equal(await runIngestStep(d, kv as never, ctx, 'malpkg'), 'finish')
    assert.equal(await runIngestStep(d, kv as never, ctx, 'otx' as never), 'epss', 'a step that is no longer run goes on')
    assert.equal(await runIngestStep(d, kv as never, ctx, 'finish'), null)
    assert.equal((await all(t)).length, 2)
    const matched = await d.select().from(events).where(eq(events.assetId, asset))
    assert.equal(matched.length, 1, 'the finish step matched the asset against the new ThreatFox entry')
    assert.equal(matched[0]!.eventType, 'cti_match')
    const feed = JSON.parse(kv.m.get('cti_last_ingest')!) as { feeds: Record<string, { ok: boolean; count: number }> }
    assert.deepEqual([feed.feeds['CISA KEV']!.ok, feed.feeds['CISA KEV']!.count, feed.feeds['ThreatFox']!.ok, feed.feeds['MyCERT']!.ok], [true, 1, true, false])
    // retention (services/retention.ts) is another area: its stale-indicator delete is the one failure that may be logged here
    assert.deepEqual(log.unexpected([/Deleting stale indicators failed/, /MyCERT failed/]), [])
    void assetAddresses
  } finally { f.restore(); log.restore(); t.close() }
})
