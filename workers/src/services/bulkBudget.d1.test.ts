// The statement budget of the CTI bulk paths at their real maximum (D1 allows 1000 queries per Worker invocation, 100 bound
// parameters and 100 KB of SQL per statement; the testDb shim throws on the last two and counts the first in stats.statements).
// Setup rows go in with one raw statement each (the test's own seeding, outside the limits); the code under test goes through db.
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedTenant } from '../db/testing/seed'
import { catchErrors } from '../db/testing/pending'
import { auditLogs, ctiIndicators, cveFindings, events, tiEvents } from '../db/schema.d1'
import { MATCH_CHUNK, matchIocs } from './iocMatch'
import { MYCERT_PER_RUN, ingestMycert } from './mycert'
import { EPSS_MAX_PER_RUN, refreshEpss } from './epss'
import { checkMaliciousPackages } from './maliciousPackages'
import { reflagWarninglists, runIngestStep } from './cti'

before(() => { mock.method(console, 'log', () => {}); mock.method(console, 'warn', () => {}) })
after(() => { mock.restoreAll() })

type T = ReturnType<typeof testDb>
const BUDGET = 1000

/** n assets of one tenant, host `h<i>`, public address 45.<i / 256>.<i % 256>.10 (i from 0). One statement. */
function bulkAssets(t: T, tenantId: string, n: number) {
  t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, ip_address)
    WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
    SELECT ?, 'h' || i, '45.' || (i / 256) || '.' || (i % 256) || '.10' FROM n`).run(n, tenantId)
}
/** Feed indicators for the same addresses, the first `n`. */
function bulkIndicators(t: T, n: number, type = 'ip') {
  t.raw.prepare(`INSERT OR IGNORE INTO cti_indicators (source, indicator_type, value, confidence_score, last_seen)
    WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
    SELECT 'ThreatFox', ?, '45.' || (i / 256) || '.' || (i % 256) || '.10', 0.9, strftime('%Y-%m-%dT%H:%M:%fZ','now') FROM n`).run(n, type)
}
const used = (t: T, from: number) => t.stats.statements - from

test('matchIocs over every asset: 3,000 matches open, then 1,000 resolve, in a few statements with an audit row per change', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    bulkAssets(t, tenant, 3000)
    bulkIndicators(t, 3000)
    let from = t.stats.statements
    const first = await matchIocs(t.db, { all: true })
    assert.deepEqual(first, { created: 3000, reopened: 0, resolved: 0 })
    assert.ok(used(t, from) < 100, `${used(t, from)} statements to open 3,000 alerts`)
    const open = await t.db.select().from(events).where(eq(events.eventType, 'cti_match'))
    assert.equal(open.length, 3000)
    assert.ok(open.every((e) => e.status === 'open' && e.occurrences === 1))
    const links = t.raw.prepare('SELECT count(*) AS n FROM event_cti_indicators').get() as { n: number }
    assert.equal(Number(links.n), 3000)
    from = t.stats.statements
    assert.deepEqual(await matchIocs(t.db, { all: true }), { created: 0, reopened: 0, resolved: 0 }, 'nothing changed: nothing written')
    // the read runs a slice of MATCH_CHUNK assets at a time (D1's CPU limit), so it adds one statement per slice; the writes stay a few
    assert.ok(used(t, from) < 10 + Math.ceil(3000 / MATCH_CHUNK), `${used(t, from)} statements for a run that changes nothing`)
    // 1,000 values leave the feed: their alerts resolve
    t.raw.prepare(`DELETE FROM cti_indicators WHERE rowid IN (SELECT rowid FROM cti_indicators ORDER BY value LIMIT 1000)`).run()
    from = t.stats.statements
    const second = await matchIocs(t.db, { all: true })
    assert.deepEqual(second, { created: 0, reopened: 0, resolved: 1000 })
    assert.ok(used(t, from) < 100, `${used(t, from)} statements to resolve 1,000 alerts`)
    const closed = (await t.db.select().from(events).where(eq(events.status, 'resolved'))).length
    assert.equal(closed, 1000)
    // the 1,000 come back: reopened, one more occurrence each, an audit row each
    bulkIndicators(t, 3000)
    from = t.stats.statements
    const third = await matchIocs(t.db, { all: true })
    assert.deepEqual(third, { created: 0, reopened: 1000, resolved: 0 })
    assert.ok(used(t, from) < 100, `${used(t, from)} statements to reopen 1,000 alerts`)
    const audits = (await t.db.select().from(auditLogs)).filter((a) => a.actionType === 'alert_auto')
    assert.equal(audits.length, 2000, '1,000 resolutions and 1,000 reopenings')
    assert.equal((await t.db.select().from(events).where(eq(events.occurrences, 2))).length, 1000)
  } finally { t.close() }
})

test('the nightly finish step on 3,000 assets and 3,000 CVE findings stays far under 1000 statements', async () => {
  const t = testDb()
  const real = globalThis.fetch
  const errors = catchErrors()
  globalThis.fetch = (async () => new Response('{}', { status: 500 })) as typeof fetch
  try {
    const tenant = await seedTenant(t.db)
    bulkAssets(t, tenant, 3000)
    bulkIndicators(t, 3000)
    // a feed CDN address and a top domain waiting for the re-check, 2,000 findings whose KEV mark must be set
    t.raw.prepare(`INSERT INTO cti_indicators (source, indicator_type, value) VALUES ('ThreatFox', 'ip', '104.16.0.7'), ('ThreatFox', 'domain', 'google.com')`).run()
    t.raw.prepare(`INSERT INTO cti_indicators (source, indicator_type, value, confidence_score, last_seen)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 2000)
      SELECT 'CISA KEV', 'cve', 'CVE-2024-' || (10000 + i), 1, strftime('%Y-%m-%dT%H:%M:%fZ','now') FROM n`).run()
    const [asset] = t.raw.prepare('SELECT asset_id FROM assets LIMIT 1').all() as { asset_id: string }[]
    t.raw.prepare(`INSERT INTO events (asset_id, event_type, severity, details)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 2000)
      SELECT ?, 'cve_detected', 'high', '{}' FROM n`).run(asset!.asset_id)
    t.raw.prepare(`INSERT INTO cve_findings (event_id, asset_id, cve_id, package_name, severity)
      SELECT e.event_id, e.asset_id, 'CVE-2024-' || (10000 + row_number() OVER ()  - 1), 'pkg' || row_number() OVER (), 'high'
      FROM events e WHERE e.event_type = 'cve_detected'`).run()
    const from = t.stats.statements
    const next = await runIngestStep(t.db, { get: async () => null, put: async () => {} } as never, { threatFox: '' }, 'finish')
    assert.equal(next, null)
    assert.ok(used(t, from) < 200, `${used(t, from)} statements for the finish step`)
    assert.equal((await t.db.select().from(events).where(eq(events.eventType, 'cti_match'))).length, 3000)
    assert.equal((await t.db.select().from(cveFindings).where(eq(cveFindings.kev, true))).length, 2000)
    const flagged = await t.db.select().from(ctiIndicators).where(eq(ctiIndicators.value, 'google.com'))
    // marked safe-listed by the re-check, then purged by the retention step that follows it (services/retention.ts)
    assert.equal(flagged.length, 0)
    assert.deepEqual(errors.messages, [])
  } finally { globalThis.fetch = real; errors.restore(); t.close() }
})

test('the warninglist re-check on 20,000 stored indicators marks the CDN ones in a handful of statements', async () => {
  const t = testDb()
  try {
    // 15,000 addresses outside any list, 2,500 inside Cloudflare's 104.16.0.0/13 (as an address and as a URL host), 2,500 top-site and gov.my domains
    t.raw.prepare(`INSERT INTO cti_indicators (source, indicator_type, value)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 15000)
      SELECT 'ThreatFox', 'ip', '45.' || (i / 65536) || '.' || ((i / 256) % 256) || '.' || (i % 256) FROM n`).run()
    t.raw.prepare(`INSERT INTO cti_indicators (source, indicator_type, value)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 2500)
      SELECT 'ThreatFox', CASE WHEN i % 2 = 0 THEN 'ip' ELSE 'url' END,
             CASE WHEN i % 2 = 0 THEN '104.16.' || (i / 256) || '.' || (i % 256) ELSE 'http://104.17.' || (i / 256) || '.' || (i % 256) || '/x' END FROM n`).run()
    t.raw.prepare(`INSERT INTO cti_indicators (source, indicator_type, value)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 2500)
      SELECT 'ThreatFox', 'domain', 'dept' || i || '.gov.my' FROM n`).run()
    const from = t.stats.statements
    const marked = await reflagWarninglists(t.db)
    assert.equal(marked, 5000)
    assert.ok(used(t, from) < 40, `${used(t, from)} statements for 20,000 rows`)
    const by = t.raw.prepare('SELECT warning, count(*) AS n FROM cti_indicators GROUP BY warning ORDER BY warning').all() as { warning: string | null; n: number }[]
    assert.deepEqual(by.map((r) => [r.warning, Number(r.n)]), [[null, 15000], ['cdn', 2500], ['my-official-domain', 2500]])
    assert.equal(await reflagWarninglists(t.db), 0)
  } finally { t.close() }
})

test('the nightly malicious package run at its cap (10,000 packages, 10 OSV calls) writes 1,000 alerts in a few statements', async () => {
  const t = testDb()
  const real = globalThis.fetch
  const calls: number[] = []
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    if (String(url).endsWith('/querybatch')) {
      const queries = (JSON.parse(String(init?.body)) as { queries: { package: { name?: string; purl?: string } }[] }).queries
      calls.push(queries.length)
      const nameOf = (q: { package: { name?: string; purl?: string } }) => q.package.name ?? q.package.purl!.replace(/^pkg:[a-z]+\//, '').replace(/@.*$/, '')
      return new Response(JSON.stringify({ results: queries.map((q) => (nameOf(q).endsWith('0') ? { vulns: [{ id: 'MAL-2024-' + nameOf(q).slice(3) }] } : {})) }))
    }
    return new Response(JSON.stringify({ summary: 'Malicious code', affected: [{ versions: ['1.0.0'] }] }))
  }) as typeof fetch
  const kv = { m: new Map<string, string>(), get: async function (k: string) { return this.m.get(k) ?? null }, put: async function (k: string, v: string) { this.m.set(k, v) } }
  try {
    const tenant = await seedTenant(t.db)
    bulkAssets(t, tenant, 500)
    t.raw.prepare(`INSERT INTO dependencies (asset_id, name, version, package_manager)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 10000)
      SELECT (SELECT asset_id FROM assets WHERE hostname = 'h' || (i % 500)), 'pkg' || i, '1.0.0', 'npm' FROM n`).run()
    let from = t.stats.statements
    const first = await checkMaliciousPackages(t.db, kv as never, { nightly: true })
    assert.deepEqual([first.checked, first.malicious, first.created, first.reopened, first.resolved], [10000, 1000, 1000, 0, 0])
    assert.deepEqual(calls, Array(10).fill(1000))
    assert.ok(used(t, from) < 60, `${used(t, from)} statements`)
    assert.equal((await t.db.select().from(events).where(eq(events.eventType, 'cti_match'))).length, 1000)
    kv.m.set('malpkg:offset', '0')
    from = t.stats.statements
    const again = await checkMaliciousPackages(t.db, kv as never, { nightly: true })
    assert.deepEqual([again.created, again.reopened], [0, 0])
    assert.ok(used(t, from) < 60, `${used(t, from)} statements for the second run`)
    assert.equal((await t.db.select().from(events).where(eq(events.eventType, 'cti_match'))).length, 1000)
  } finally { globalThis.fetch = real; t.close() }
})

test('EPSS at its cap of 900 CVEs per run asks FIRST for 900 and writes the scores in a few statements', async () => {
  const t = testDb()
  const real = globalThis.fetch
  const asked: number[] = []
  globalThis.fetch = (async (url: string | URL | Request) => {
    const ids = new URL(String(url)).searchParams.get('cve')!.split(',')
    asked.push(ids.length)
    return new Response(JSON.stringify({ data: ids.map((cve) => ({ cve, epss: '0.12345' })) }))
  }) as typeof fetch
  try {
    const tenant = await seedTenant(t.db)
    bulkAssets(t, tenant, 1)
    const [asset] = t.raw.prepare('SELECT asset_id FROM assets').all() as { asset_id: string }[]
    t.raw.prepare(`INSERT INTO events (asset_id, event_type, severity, details) VALUES (?, 'cve_detected', 'high', '{}')`).run(asset!.asset_id)
    const [ev] = t.raw.prepare('SELECT event_id FROM events').all() as { event_id: string }[]
    t.raw.prepare(`INSERT INTO cve_findings (event_id, asset_id, cve_id, package_name, severity, cvss)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 1500)
      SELECT ?, ?, 'CVE-2024-' || (10000 + i), 'p' || i, 'high', (i % 100) / 10.0 FROM n`).run(ev!.event_id, asset!.asset_id)
    assert.equal(EPSS_MAX_PER_RUN, 900)
    const from = t.stats.statements
    const r = await refreshEpss(t.db)
    assert.deepEqual(r, { updated: 900, waiting: 1 })
    assert.ok(asked.length >= 1 && asked.reduce((a, b) => a + b, 0) === 900, JSON.stringify(asked))
    assert.ok(used(t, from) < 20, `${used(t, from)} statements`)
    assert.equal((await t.db.select().from(cveFindings).where(eq(cveFindings.epss, '0.12345'))).length, 900)
  } finally { globalThis.fetch = real; t.close() }
})

const advisoryPage = (id: string, cve: string, hashes: string[]) => `<html><body><div class="post-title"><h6 style="margin:0">${id}: MyCERT Advisory - Flaw ${id}</h6></div>
  <ul class="meta"><li><i class="fas fa-calendar-alt"></i>&nbsp;&nbsp;11 Nov 2026</li><li><i class="fas fa-file"></i>&nbsp;&nbsp;Advisory</li></ul>
  <div class="post-cont" style="color:black;"><p><strong>1.0 Introduction</strong></p><p>A flaw tracked as ${cve} is being actively exploited in the wild. MyCERT rates this HIGH.</p>
  <p><strong>4.0 Indicators of Compromise</strong></p>${hashes.map((h) => `<p>${h}</p>`).join('')}</div></body></html>`

test('the MyCERT nightly load at its cap (15 advisories, 700 indicators each) stays far under 1000 statements', async () => {
  const t = testDb()
  try {
    const ids = Array.from({ length: MYCERT_PER_RUN + 5 }, (_, i) => `MA-${3000 + i}.122026`)
    const rss = `<rss><channel>${ids.map((id) => `<item><title>${id}: MyCERT Advisory - Flaw ${id}</title><description>Published date: 11 November 2026, 9:33 pm</description><link>https://example.test/a/${id}</link></item>`).join('')}</channel></rss>`
    const pages = new Map(ids.map((id, n) => [`https://example.test/a/${id}`,
      advisoryPage(id, `CVE-2026-${400000 + n}`, Array.from({ length: 700 }, (_, k) => (n * 1000 + k).toString(16).padStart(64, 'a')))]))
    const from = t.stats.statements
    const run = await ingestMycert(t.db, { fetchText: async (u) => (u.includes('feed') || u.includes('rss') ? rss : pages.get(u) ?? rss) })
    assert.deepEqual([run.listed, run.added, run.failed, run.stored], [20, MYCERT_PER_RUN, 0, MYCERT_PER_RUN])
    assert.ok(used(t, from) < 150, `${used(t, from)} statements`)
    assert.equal((await t.db.select().from(tiEvents)).length, MYCERT_PER_RUN)
    const attrs = (t.raw.prepare('SELECT count(*) AS n FROM cti_indicators WHERE ti_event_id IS NOT NULL').get() as { n: number }).n
    assert.equal(Number(attrs), MYCERT_PER_RUN * 701, 'each advisory: its CVE and 700 hashes')
  } finally { t.close() }
})

