// services/threatIntel.ts on D1. Expected values come from the Postgres SQL of 27cd9d1 (regexes, ANY(text[]), the CTE and
// LATERAL of refreshCveIntel, the jsonb rewrite of refreshServiceKev, DELETE ... USING).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { rows } from '../db/d1Sql'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { ctiIndicators, cveFindings, eventCtiIndicators, events, tenants, tiEventAlertChoices, tiEvents } from '../db/schema.d1'
import {
  KEV_SOURCE, cveExploitedSql, cveIntelFor, indicatorUseSql, linkCveIndicators, refreshCveIntel, refreshServiceKev, scopeForEvent,
} from './threatIntel'

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - DAY * days)

async function useOf(t: ReturnType<typeof testDb>, values: Array<Partial<typeof ctiIndicators.$inferInsert> & { value: string; indicatorType: typeof ctiIndicators.$inferInsert['indicatorType'] }>) {
  const out: Record<string, string> = {}
  for (const v of values) await t.db.insert(ctiIndicators).values({ source: 'ThreatFox', ...v })
  const res = await rows<{ value: string; use: string }>(t.db, sql`SELECT c.value, ${indicatorUseSql('c')} AS use FROM cti_indicators c`)
  for (const r of res) out[r.value] = r.use
  return out
}

test('what an indicator is used for: every class, with URL hosts read without a regex', async () => {
  const t = testDb()
  try {
    const use = await useOf(t, [
      { indicatorType: 'ip', value: '203.0.113.9', lastSeen: ago(1) },                                  // fresh IP: agents
      { indicatorType: 'ip', value: '203.0.113.10', lastSeen: ago(40) },                                // an IP not listed for 30 days: expired
      { indicatorType: 'domain', value: 'old.example', lastSeen: ago(40) },                             // a domain lasts 90 days
      { indicatorType: 'domain', value: 'older.example', lastSeen: ago(100) },                           // expired
      { indicatorType: 'domain', value: 'safe.example', warning: 'top-domain' },                        // safe list
      { indicatorType: 'domain', value: 'quiet.example', toIds: false },                                // not for detection
      { indicatorType: 'domain', value: 'gone.example', source: 'URLhaus' },                            // retired feed
      { indicatorType: 'hash', value: 'a'.repeat(64) },                                                 // agents
      { indicatorType: 'cve', value: 'CVE-2024-0001', source: KEV_SOURCE },                              // assets
      { indicatorType: 'software', value: 'MOVEit Transfer' },                                          // assets
      { indicatorType: 'email', value: 'x@evil.example' },                                              // no data
      { indicatorType: 'url', value: 'http://198.51.100.7/x.exe' },                                      // IPv4 host: agents
      { indicatorType: 'url', value: 'http://198.51.100.8:8080' },                                       // port, no path: agents
      { indicatorType: 'url', value: 'http://user:pw@198.51.100.9/a' },                                  // user info before the address: agents
      { indicatorType: 'url', value: 'https://evil.example/path/1.2.3.4' },                              // a named host: assets
      { indicatorType: 'url', value: 'http://1111.2.3.4/x' },                                            // not an address (four digits): assets
      { indicatorType: 'url', value: 'http://1.2.3/x' },                                                 // three parts: assets
      { indicatorType: 'url', value: 'http://1.2.3.4.5/x' },                                             // five parts: assets
      { indicatorType: 'url', value: 'http://a@b@198.51.100.11/x' },                                     // two @: not matched by the regex either
      { indicatorType: 'url', value: 'ftp://198.51.100.12' },                                            // other scheme, end of text: agents
      { indicatorType: 'url', value: '198.51.100.13/path' },                                             // no scheme: assets
    ])
    assert.deepEqual(use, {
      '203.0.113.9': 'agents', '203.0.113.10': 'reference:expired', 'old.example': 'agents', 'older.example': 'reference:expired',
      'safe.example': 'reference:safe_list', 'quiet.example': 'reference:not_for_detection', 'gone.example': 'reference:retired',
      ['a'.repeat(64)]: 'agents', 'CVE-2024-0001': 'assets', 'MOVEit Transfer': 'assets', 'x@evil.example': 'reference:no_data',
      'http://198.51.100.7/x.exe': 'agents', 'http://198.51.100.8:8080': 'agents', 'http://user:pw@198.51.100.9/a': 'agents',
      'https://evil.example/path/1.2.3.4': 'assets', 'http://1111.2.3.4/x': 'assets', 'http://1.2.3/x': 'assets',
      'http://1.2.3.4.5/x': 'assets', 'http://a@b@198.51.100.11/x': 'assets', 'ftp://198.51.100.12': 'agents', '198.51.100.13/path': 'assets',
    })
  } finally { t.close() }
})

test('a MyCERT advisory value ages from the advisory date, an analyst event\'s never does', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const [mycert] = await t.db.insert(tiEvents).values({ tenantId: null, title: 'MyCERT MA-1', status: 'published', distribution: 'platform', origin: 'mycert', externalId: 'MA-1' }).returning()
    const [own] = await t.db.insert(tiEvents).values({ tenantId: tenant, title: 'Own', status: 'published' }).returning()
    const use = await useOf(t, [
      { indicatorType: 'ip', value: '203.0.113.20', source: 'MyCERT', tiEventId: mycert!.tiEventId, lastSeen: ago(40) },   // 40 days after the advisory: expired
      { indicatorType: 'ip', value: '203.0.113.21', source: 'MyCERT', tiEventId: mycert!.tiEventId, lastSeen: ago(3) },
      { indicatorType: 'ip', value: '203.0.113.22', source: 'Event: Own', tiEventId: own!.tiEventId, lastSeen: ago(400) },     // an analyst's: never
    ])
    assert.deepEqual(use, { '203.0.113.20': 'reference:expired', '203.0.113.21': 'agents', '203.0.113.22': 'agents' })
  } finally { t.close() }
})

test('exploited in the wild: a CISA KEV entry or a published MyCERT advisory\'s exploited CVE, from the JSON list', async () => {
  const t = testDb()
  try {
    await t.db.insert(ctiIndicators).values({ source: KEV_SOURCE, indicatorType: 'cve', value: 'CVE-2024-1111' })
    await t.db.insert(tiEvents).values({ tenantId: null, title: 'MyCERT MA-2', status: 'published', distribution: 'platform', origin: 'mycert', externalId: 'MA-2', exploitedCves: ['CVE-2024-2222', 'CVE-2024-3333'] })
    await t.db.insert(tiEvents).values({ tenantId: null, title: 'MyCERT MA-3 draft', status: 'draft', distribution: 'platform', origin: 'mycert', externalId: 'MA-3', exploitedCves: ['CVE-2024-4444'] })
    await t.db.insert(tiEvents).values({ tenantId: null, title: 'No list', status: 'published', distribution: 'platform', origin: 'mycert', externalId: 'MA-4' })
    const check = async (id: string) => (await rows<{ x: number }>(t.db, sql`SELECT ${cveExploitedSql(sql`${id}`)} AS x`, { x: 'bool' } as never))[0]!.x
    assert.equal(await check('CVE-2024-1111'), true)
    assert.equal(await check('CVE-2024-3333'), true)
    assert.equal(await check('CVE-2024-4444'), false, 'a draft names nothing')
    assert.equal(await check('CVE-2024-9999'), false)
    assert.equal(typeof (await check('CVE-2024-9999')), 'boolean')
  } finally { t.close() }
})

test('a package waiting for a fix gets an alert when one of its CVEs goes on CISA KEV', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'srv', criticalityScore: 5 })
    await t.db.insert(cveFindings).values([
      { eventId: null, assetId, cveId: 'CVE-2026-0001', packageType: 'deb', packageName: 'bpftool', sourceName: 'linux', packageVersion: '7.0', severity: 'high' },
      { eventId: null, assetId, cveId: 'CVE-2026-0002', packageType: 'deb', packageName: 'linux-perf', sourceName: 'linux', packageVersion: '7.0', severity: 'medium' },
    ])
    assert.equal(await refreshCveIntel(t.db, { assetId }), 0, 'nothing changed: no alert')
    assert.equal((await t.db.select().from(events).where(eq(events.assetId, assetId))).length, 0)

    await t.db.insert(ctiIndicators).values({ source: KEV_SOURCE, indicatorType: 'cve', value: 'CVE-2026-0002' })
    assert.equal(await refreshCveIntel(t.db, { assetId }), 1)
    const [ev] = await t.db.select().from(events).where(eq(events.assetId, assetId))
    assert.deepEqual([ev!.status, (ev!.details as any).package_name, (ev!.details as any).kev_count], ['open', 'linux', 1])
    const fs = await t.db.select().from(cveFindings).where(eq(cveFindings.assetId, assetId))
    assert.ok(fs.every((f) => f.eventId === ev!.eventId), 'both binaries\' findings belong to the new alert')
    assert.ok(fs.every((f) => f.lastSeen.getTime() < Date.now() + 1000 && f.fixedAt === null), 'not marked fixed by the re-plan')
  } finally { t.close() }
})

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'web-01', criticalityScore: 5 })
  const otherAsset = await seedAsset(t.db, { tenantId: other, hostname: 'web-02', criticalityScore: 5 })
  return { t, tenantId, other, assetId, otherAsset }
}

test('cveIntelFor: KEV and event titles for the tenant\'s CVEs, a list of 150 ids, the shared-event opt-in', async () => {
  const w = await world()
  try {
    const d = w.t.db
    await d.insert(ctiIndicators).values({ source: KEV_SOURCE, indicatorType: 'cve', value: 'CVE-2024-0001' })
    const ev = async (over: Partial<typeof tiEvents.$inferInsert>) => (await d.insert(tiEvents).values({ title: 't', ...over }).returning())[0]!
    const own = await ev({ tenantId: w.tenantId, title: 'Own advisory', status: 'published' })
    const draft = await ev({ tenantId: w.tenantId, title: 'Draft', status: 'draft' })
    const shared = await ev({ tenantId: w.other, title: 'Shared by other', status: 'published', distribution: 'all_tenants' })
    const mycert = await ev({ tenantId: null, title: 'MyCERT MA-9', status: 'published', distribution: 'platform', origin: 'mycert', externalId: 'MA-9', exploitedCves: ['CVE-2024-0002'] })
    for (const [e, cve] of [[own, 'CVE-2024-0001'], [own, 'CVE-2024-0002'], [draft, 'CVE-2024-0003'], [shared, 'CVE-2024-0004'], [mycert, 'CVE-2024-0002']] as const) {
      await d.insert(ctiIndicators).values({ source: `Event: ${e.title}`, indicatorType: 'cve', value: cve, tiEventId: e.tiEventId, tenantId: e.tenantId })
    }
    await d.insert(ctiIndicators).values({ source: 'x', indicatorType: 'cve', value: 'CVE-2024-0005', toIds: false })
    await d.insert(ctiIndicators).values({ source: 'x', indicatorType: 'cve', value: 'CVE-2024-0006', warning: 'cdn' })
    const ids = ['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003', 'CVE-2024-0004', 'CVE-2024-0005', 'CVE-2024-0006',
      ...Array.from({ length: 150 }, (_, i) => `CVE-2023-${String(i).padStart(4, '0')}`)]
    const got = await cveIntelFor(d, w.tenantId, ids)
    assert.deepEqual([...got.keys()].sort(), ['CVE-2024-0001', 'CVE-2024-0002'], 'draft, other tenant\'s shared (no opt-in), to_ids off and warninglist are left out')
    assert.deepEqual(got.get('CVE-2024-0001'), { kev: true, titles: ['Own advisory'] })
    assert.equal(got.get('CVE-2024-0002')!.kev, true, 'named exploited by a published MyCERT advisory')
    assert.deepEqual(got.get('CVE-2024-0002')!.titles.sort(), ['MyCERT MA-9', 'Own advisory'])
    assert.equal((await cveIntelFor(d, w.tenantId, [])).size, 0)

    // opting in to shared events brings the other tenant's event; a choice for one event overrides the default
    await d.update(tenants).set({ sharedEventAlerts: true }).where(eq(tenants.tenantId, w.tenantId))
    assert.ok((await cveIntelFor(d, w.tenantId, ['CVE-2024-0004'])).has('CVE-2024-0004'))
    await d.insert(tiEventAlertChoices).values({ tenantId: w.tenantId, tiEventId: shared.tiEventId, alerts: false })
    assert.equal((await cveIntelFor(d, w.tenantId, ['CVE-2024-0004'])).size, 0)
    // a tenant-less asset sees feed entries and platform events only
    const none = await cveIntelFor(d, null, ['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0004'])
    assert.deepEqual([...none.keys()].sort(), ['CVE-2024-0001', 'CVE-2024-0002'])
  } finally { w.t.close() }
})

async function packageAlert(w: Awaited<ReturnType<typeof world>>, cves: string[], over: { assetId?: string } = {}) {
  const d = w.t.db
  const assetId = over.assetId ?? w.assetId
  const eventId = await seedEvent(d, { assetId, eventType: 'cve_detected', severity: 'high', details: { shape: 'package', package_name: 'openssl' } })
  for (const cve of cves) {
    await d.insert(cveFindings).values({ eventId, assetId, cveId: cve, packageName: 'openssl', packageVersion: '1.0', severity: 'high', cvss: '7.5' })
  }
  return eventId
}

test('refreshCveIntel marks findings from matchable indicators, reports changed alerts, links them, and clears what no longer holds', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const e1 = await packageAlert(w, ['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0009'])
    const e2 = await packageAlert(w, ['CVE-2024-0001'], { assetId: w.otherAsset })
    await d.insert(ctiIndicators).values({ source: KEV_SOURCE, indicatorType: 'cve', value: 'CVE-2024-0001' })
    const own = (await d.insert(tiEvents).values({ tenantId: w.tenantId, title: 'Own advisory', status: 'published' }).returning())[0]!
    const second = (await d.insert(tiEvents).values({ tenantId: w.tenantId, title: 'A second advisory', status: 'published' }).returning())[0]!
    for (const e of [own, second]) await d.insert(ctiIndicators).values({ source: `Event: ${e.title}`, indicatorType: 'cve', value: 'CVE-2024-0002', tiEventId: e.tiEventId, tenantId: w.tenantId })
    const draft = (await d.insert(tiEvents).values({ tenantId: w.tenantId, title: 'Draft', status: 'draft' }).returning())[0]!
    await d.insert(ctiIndicators).values({ source: 'Event: Draft', indicatorType: 'cve', value: 'CVE-2024-0009', tiEventId: draft.tiEventId, tenantId: w.tenantId })

    const changed = await refreshCveIntel(d, { tenantId: w.tenantId })
    assert.equal(typeof changed, 'number')
    assert.ok(changed >= 1)
    const fs = await d.select().from(cveFindings).where(eq(cveFindings.eventId, e1))
    const by = Object.fromEntries(fs.map((f) => [f.cveId, f]))
    assert.deepEqual([by['CVE-2024-0001']!.hasCtiMatch, by['CVE-2024-0001']!.kev, by['CVE-2024-0001']!.tiEventTitles], [true, true, []])
    assert.deepEqual([by['CVE-2024-0002']!.hasCtiMatch, by['CVE-2024-0002']!.kev], [true, false])
    assert.deepEqual(by['CVE-2024-0002']!.tiEventTitles, ['A second advisory', 'Own advisory'], 'titles in order')
    assert.deepEqual([by['CVE-2024-0009']!.hasCtiMatch, by['CVE-2024-0009']!.kev, by['CVE-2024-0009']!.tiEventTitles], [false, false, []], 'a draft event marks nothing')
    // the other tenant's finding was outside the scope
    assert.deepEqual((await d.select().from(cveFindings).where(eq(cveFindings.eventId, e2)))[0]!.hasCtiMatch, false)
    const [alert] = await d.select().from(events).where(eq(events.eventId, e1))
    assert.equal((alert!.details as { kev_count: number }).kev_count, 1, 'the package alert summed the marks up')

    // links: the alert points at the matchable indicators of its CVEs
    const links = await d.select().from(eventCtiIndicators).where(eq(eventCtiIndicators.eventId, e1))
    assert.equal(links.length, 3, 'KEV 0001, and the two events\' 0002')

    // the same refresh again changes nothing
    assert.equal(await refreshCveIntel(d, { tenantId: w.tenantId }), 0)
    assert.equal((await d.select().from(eventCtiIndicators).where(eq(eventCtiIndicators.eventId, e1))).length, 3)

    // everything, one asset; then an unpublished event clears its mark and its link
    assert.equal(await refreshCveIntel(d, { all: true }) >= 1, true, 'the other tenant\'s alert is now marked')
    assert.equal((await d.select().from(cveFindings).where(eq(cveFindings.eventId, e2)))[0]!.kev, true)
    await d.update(tiEvents).set({ status: 'draft' }).where(eq(tiEvents.tiEventId, own.tiEventId))
    await d.update(tiEvents).set({ status: 'draft' }).where(eq(tiEvents.tiEventId, second.tiEventId))
    assert.ok(await refreshCveIntel(d, { assetId: w.assetId }) >= 1)
    const after = (await d.select().from(cveFindings).where(eq(cveFindings.eventId, e1))).find((f) => f.cveId === 'CVE-2024-0002')!
    assert.deepEqual([after.hasCtiMatch, after.tiEventTitles], [false, []])
    assert.equal((await d.select().from(eventCtiIndicators).where(eq(eventCtiIndicators.eventId, e1))).length, 1, 'only the KEV link is left')
    await linkCveIndicators(d, { all: true })
    assert.equal((await d.select().from(eventCtiIndicators)).length, 2)
  } finally { w.t.close() }
})

test('refreshServiceKev rewrites the CVE list of a vulnerable-service alert, counts KEV, raises severity once', async () => {
  const w = await world()
  try {
    const d = w.t.db
    await d.insert(ctiIndicators).values({ source: KEV_SOURCE, indicatorType: 'cve', value: 'CVE-2024-0001' })
    const svc = await seedEvent(d, {
      assetId: w.assetId, eventType: 'vulnerable_service', severity: 'medium',
      details: { cves: [{ id: 'CVE-2024-0002', cvss: 5 }, { id: 'CVE-2024-0001', cvss: 9.8 }, { id: 'CVE-2024-0003', kev: true }], kev_count: 0, kev: false },
    })
    const closed = await seedEvent(d, { assetId: w.assetId, eventType: 'vulnerable_service', severity: 'low', status: 'resolved', details: { cves: [{ id: 'CVE-2024-0001' }] } })
    const noList = await seedEvent(d, { assetId: w.assetId, eventType: 'vulnerable_service', severity: 'low', details: { cves: 'none' } })
    assert.equal(await refreshServiceKev(d, { tenantId: w.tenantId }), 1)
    const [got] = await d.select().from(events).where(eq(events.eventId, svc))
    const details = got!.details as { cves: Array<Record<string, unknown>>; kev_count: number; kev: boolean; has_cti_match: boolean }
    assert.deepEqual(details.cves, [{ id: 'CVE-2024-0002', cvss: 5 }, { id: 'CVE-2024-0001', cvss: 9.8, kev: true }, { id: 'CVE-2024-0003' }], 'order kept; kev set on the listed one, removed from the rest')
    assert.deepEqual([details.kev_count, details.kev, details.has_cti_match, got!.severity], [1, true, true, 'high'])
    assert.equal(typeof details.kev, 'boolean')
    assert.equal((await d.select().from(events).where(eq(events.eventId, closed)))[0]!.severity, 'low', 'a resolved alert is not touched')
    assert.deepEqual((await d.select().from(events).where(eq(events.eventId, noList)))[0]!.details, { cves: 'none' })
    assert.equal(await refreshServiceKev(d, { all: true }), 0, 'second run: nothing changed')
    assert.equal(await refreshServiceKev(d, { assetId: w.assetId }), 0)
    // KEV drops the CVE: the marks and counts go back
    await d.delete(ctiIndicators).where(eq(ctiIndicators.value, 'CVE-2024-0001'))
    assert.equal(await refreshServiceKev(d, { all: true }), 1)
    const after = (await d.select().from(events).where(eq(events.eventId, svc)))[0]!.details as typeof details
    assert.deepEqual([after.kev_count, after.kev, after.has_cti_match], [0, false, false])
    assert.deepEqual(after.cves.map((c) => c.kev), [undefined, undefined, undefined])
  } finally { w.t.close() }
})

test('scopeForEvent: a tenant\'s own event stays in its tenant, a shared or platform one reaches all', () => {
  assert.deepEqual(scopeForEvent({ tenantId: 't1', distribution: 'organisation' }), { tenantId: 't1' })
  assert.deepEqual(scopeForEvent({ tenantId: 't1', distribution: 'all_tenants' }), { all: true })
  assert.deepEqual(scopeForEvent({ tenantId: 't1', distribution: 'organisation' }, 'all_tenants'), { all: true })
  assert.deepEqual(scopeForEvent({ tenantId: null, distribution: 'platform' }), { all: true })
})
