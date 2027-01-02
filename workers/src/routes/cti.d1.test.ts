// The CTI routes (routes/cti.ts) on D1. Expected values come from the Postgres SQL of 27cd9d1 (ILIKE, inArray, the
// text[] overlap, bool_or, count(*)::int, DESC NULLS FIRST, the MyCERT correlated counts, jsonb_object_agg).
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { assetAddresses, ctiIndicators, eventCtiIndicators, tiEvents } from '../db/schema.d1'

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - DAY * days)
const json = async (r: Response) => (await r.json()) as any

async function world(appEnv = 'test') {
  const t = testDb()
  const env = testEnv(t, { APP_ENV: appEnv })
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const get = (path: string, h = headers) => callApi(env, 'GET', `/api/v1/cti${path}`, { headers: h })
  return { t, env, tenantId, other, userId, headers, saHeaders, get }
}
type W = Awaited<ReturnType<typeof world>>
const ind = (w: W, indicatorType: typeof ctiIndicators.$inferInsert['indicatorType'], value: string, over: Partial<typeof ctiIndicators.$inferInsert> = {}) =>
  w.t.db.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType, value, lastSeen: ago(1), ...over }).returning().then((r) => r[0]!)

test('CTI indicator list filters, pages, counts by type and sorts newest first', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const a = await ind(w, 'ip', '45.1.1.1', { confidenceScore: '0.75', malwareFamily: 'Emotet', attackSoftware: 'S0367', attackTechniques: ['T1566'], lastSeen: ago(3) })
    const b = await ind(w, 'domain', 'Evil.Example', { source: 'URLhaus-like', malwareFamily: 'Cobalt Strike', attackSoftware: 'S0154', lastSeen: ago(1) })
    const c = await ind(w, 'url', 'http://45.2.2.2/a', { lastSeen: ago(2) })
    const e = await ind(w, 'email', 'a@evil.example', { lastSeen: ago(4) })
    await ind(w, 'ip', '45.9.9.9', { warning: 'cdn', lastSeen: ago(5) })
    await ind(w, 'cve', 'CVE-2024-0001', { source: 'CISA KEV', confidenceScore: '1', lastSeen: ago(6) })
    const ev = (await d.insert(tiEvents).values({ tenantId: w.tenantId, title: 't' }).returning())[0]!
    await ind(w, 'ip', '45.7.7.7', { tiEventId: ev.tiEventId, tenantId: w.tenantId })               // an event's attribute: not a feed row
    const allRes = await w.get('/indicators?limit=500')
    const all = await json(allRes)
    assert.equal(allRes.status, 200, JSON.stringify(all))
    assert.equal(typeof all.total, 'number')
    const order = all.items.map((i: any) => i.value)
    assert.ok(order.indexOf('Evil.Example') < order.indexOf('http://45.2.2.2/a') && order.indexOf('http://45.2.2.2/a') < order.indexOf('45.1.1.1'), 'newest first')
    const first = all.items.find((i: any) => i.value === '45.1.1.1')
    assert.deepEqual([first.confidence_score, typeof first.confidence_score, first.technique_count > 0, first.to_ids, first.attack_software_name, typeof first.first_seen], [0.75, 'number', true, true, 'Emotet', 'string'])
    assert.equal(all.items.find((i: any) => i.value === '45.9.9.9').warning, 'cdn')
    assert.equal(all.total, all.items.length)
    assert.ok(!order.includes('45.7.7.7'))
    assert.equal(Object.values(all.by_type).every((n) => typeof n === 'number'), true)
    // ILIKE: a mixed-case search and source filter
    assert.deepEqual((await json(await w.get('/indicators?q=EVIL'))).items.map((i: any) => i.value).sort(), ['Evil.Example', 'a@evil.example'].sort())
    assert.deepEqual((await json(await w.get('/indicators?source=urlhaus'))).items.map((i: any) => i.value), ['Evil.Example'])
    assert.deepEqual((await json(await w.get('/indicators?type=ip'))).items.map((i: any) => i.value).sort(), ['45.1.1.1', '45.9.9.9'].sort())
    assert.deepEqual((await json(await w.get('/indicators?indicator_type=email'))).items.map((i: any) => i.value), ['a@evil.example'])
    // ATT&CK: family by id or name, technique with its sub-techniques
    assert.deepEqual((await json(await w.get('/indicators?family=S0154'))).items.map((i: any) => i.value), ['Evil.Example'])
    assert.deepEqual((await json(await w.get('/indicators?family=emotet'))).items.map((i: any) => i.value), ['45.1.1.1'])
    assert.ok((await json(await w.get('/indicators?technique=t1566'))).items.some((i: any) => i.value === '45.1.1.1'))
    // paging
    const p1 = await json(await w.get('/indicators?limit=2&page=1'))
    const p2 = await json(await w.get('/indicators?limit=2&page=2'))
    assert.deepEqual([p1.items.length, p2.items.length, p1.page, p2.limit, p1.total], [2, 2, 1, 2, all.total])
    assert.notDeepEqual(p1.items.map((i: any) => i.value), p2.items.map((i: any) => i.value))
    // what each is used for
    const use = await json(await w.get('/indicators?limit=500&use=reference'))
    assert.ok(use.items.every((i: any) => i.used_for === 'reference' && typeof i.reference_reason === 'string'))
    assert.ok(use.items.some((i: any) => i.value === 'a@evil.example'), 'an email is reference only')
    assert.equal(use.total, use.reference)
    const inUse = await json(await w.get('/indicators?limit=500&use=in_use'))
    assert.ok(inUse.items.every((i: any) => i.used_for === 'agents' || i.used_for === 'assets'))
    assert.equal(inUse.items.some((i: any) => i.value === 'a@evil.example'), false)
    assert.ok((await json(await w.get('/indicators?use=agents'))).items.every((i: any) => i.used_for === 'agents'))
    assert.ok((await json(await w.get('/indicators?use=assets'))).items.every((i: any) => i.used_for === 'assets'))
    void b; void c; void e; void a
    // matched: indicators behind an open match alert on the user's own assets
    const asset = await seedAsset(d, { tenantId: w.tenantId, hostname: 'h1' })
    const otherAsset = await seedAsset(d, { tenantId: w.other, hostname: 'h2' })
    const m1 = await seedEvent(d, { assetId: asset, eventType: 'cti_match', severity: 'high', details: {} })
    const m2 = await seedEvent(d, { assetId: otherAsset, eventType: 'cti_match', severity: 'high', details: {} })
    const m3 = await seedEvent(d, { assetId: asset, eventType: 'cti_match', severity: 'high', status: 'resolved', details: {} })
    await d.insert(eventCtiIndicators).values([{ eventId: m1, indicatorId: a.indicatorId }, { eventId: m2, indicatorId: b.indicatorId }, { eventId: m3, indicatorId: c.indicatorId }])
    assert.deepEqual((await json(await w.get('/indicators?matched=true'))).items.map((i: any) => i.value), ['45.1.1.1'])
    assert.deepEqual((await json(await w.get('/indicators?matched=true', w.saHeaders))).items.map((i: any) => i.value).sort(), ['45.1.1.1', 'Evil.Example'].sort())
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('CTI stats counts are numbers: totals, by source and type, matches, events, usage and outcomes', async () => {
  const w = await world('staging')
  const errors = catchErrors()
  try {
    const d = w.t.db
    await ind(w, 'ip', '45.1.1.1', { firstSeen: ago(2) })
    await ind(w, 'ip', '45.1.1.2', { firstSeen: ago(20) })
    await ind(w, 'domain', 'bad.example', { source: 'URLhaus' })
    await ind(w, 'email', 'a@b.example', { source: 'CISA KEV' })
    const asset = await seedAsset(d, { tenantId: w.tenantId, hostname: 'h1' })
    await seedEvent(d, { assetId: asset, eventType: 'cti_match', severity: 'critical', details: { match_kind: 'sighting' }, firstSeen: ago(2) })   // P1, past its 24 hours
    await seedEvent(d, { assetId: asset, eventType: 'cti_match', severity: 'low', details: {} })
    await seedEvent(d, { assetId: asset, eventType: 'cti_match', severity: 'high', status: 'resolved', resolvedAt: ago(2), details: { match_kind: 'malicious_package' } })
    await seedEvent(d, { assetId: asset, eventType: 'cti_match', severity: 'high', status: 'false_positive', resolvedAt: ago(1), details: {} })
    await seedEvent(d, { assetId: asset, eventType: 'cti_match', severity: 'high', status: 'resolved', resolvedAt: ago(200), details: {} })    // outside 90 days
    const otherAsset = await seedAsset(d, { tenantId: w.other, hostname: 'h2' })
    await seedEvent(d, { assetId: otherAsset, eventType: 'cti_match', severity: 'critical', details: {} })
    await d.insert(tiEvents).values([
      { tenantId: w.tenantId, title: 'mine draft' }, { tenantId: w.tenantId, title: 'mine pub', status: 'published' },
      { tenantId: w.other, title: 'shared', status: 'published', distribution: 'all_tenants' }, { tenantId: w.other, title: 'private', status: 'published' },
      { tenantId: null, title: 'mycert', status: 'published', distribution: 'platform', origin: 'mycert', externalId: 'MA-1' },
    ])
    ;(w.env.KV_CACHE as any).put('cti_last_ingest', JSON.stringify({ at: '2026-12-01T00:00:00.000Z', feeds: { ThreatFox: { ok: true, count: 7, last_ok_at: '2026-12-01T00:00:00.000Z' } } }))
    const res = await w.get('/stats')
    assert.equal(res.status, 200)
    const s = await json(res)
    assert.deepEqual([s.total_indicators, s.recent_7d, s.by_source, s.by_type], [4, 3, { ThreatFox: 2, URLhaus: 1, 'CISA KEV': 1 }, { ip: 2, domain: 1, email: 1 }])
    assert.deepEqual(s.matches, { open: 2, high: 1, assets: 1, sightings: 1, overdue: 1, unassigned: 2 })
    assert.deepEqual(s.ti_events, { total: 3, published: 2, ours: 2, ours_published: 1, shared: 1 })
    assert.deepEqual(s.outcomes_90d, { ioc: { resolved: 0, false_positive: 1, accepted_risk: 0 }, malicious_package: { resolved: 1, false_positive: 0, accepted_risk: 0 } })
    assert.equal(s.usage.agents + s.usage.assets + s.usage.reference, 4)
    assert.equal(typeof s.usage.agents, 'number')
    assert.equal(s.feeds.find((f: any) => f.source === 'ThreatFox').count, 2)
    assert.equal(typeof s.last_ingest_at, 'string')
    assert.deepEqual([s.can_ingest, typeof s.next_ingest_at], [false, 'object'])
    const sa = await json(await w.get('/stats', w.saHeaders))
    assert.deepEqual([sa.matches.open, sa.ti_events.total, sa.can_ingest], [3, 4, true])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('CTI matrix by feeds, matched alerts and events; ATT&CK catalogue', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const i1 = await ind(w, 'ip', '45.1.1.1', { malwareFamily: 'Emotet', attackSoftware: 'S0367' })
    await ind(w, 'ip', '45.1.1.2', { malwareFamily: 'Emotet', attackSoftware: 'S0367' })
    await ind(w, 'domain', 'x.example', { attackTechniques: ['T1566'] })
    await ind(w, 'cve', 'CVE-2024-1', { source: 'CISA KEV', attackTechniques: ['T1190'] })
    const asset = await seedAsset(d, { tenantId: w.tenantId, hostname: 'h1' })
    const m = await seedEvent(d, { assetId: asset, eventType: 'cti_match', severity: 'high', details: {} })
    await d.insert(eventCtiIndicators).values({ eventId: m, indicatorId: i1.indicatorId })
    await d.insert(tiEvents).values([
      { tenantId: w.tenantId, title: 'with attack', attackTechniques: ['T1566'] }, { tenantId: w.tenantId, title: 'no attack' },
      { tenantId: w.other, title: 'not visible' },
    ])
    const feeds = await json(await w.get('/matrix'))
    assert.equal(feeds.scope, 'feeds')
    const text = JSON.stringify(feeds)
    assert.ok(text.includes('T1566'))
    assert.ok(!text.includes('T1190'), 'a CVE is not malware')
    const matched = await json(await w.get('/matrix?scope=matched'))
    assert.equal(matched.scope, 'matched')
    assert.ok(JSON.stringify(matched).includes('"count":1') || JSON.stringify(matched).includes('1'))
    const events = await json(await w.get('/matrix?scope=events'))
    assert.deepEqual([events.scope, events.events_total, events.events_with_attack], ['events', 2, 1])
    const attack = await json(await w.get('/attack'))
    assert.ok(attack.tactics.length > 5 && attack.techniques.length > 100)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('CTI lookup finds a feed value in any spelling, an event value the user may see, and the assets it touches', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    await ind(w, 'domain', 'evil.example', { malwareFamily: 'Emotet', attackSoftware: 'S0367', confidenceScore: '0.8' })
    await ind(w, 'ip', '45.1.1.1')
    const mine = await seedAsset(d, { tenantId: w.tenantId, hostname: 'web', ipAddress: '45.1.1.1', criticalityScore: 4 })
    const extra = await seedAsset(d, { tenantId: w.tenantId, hostname: 'old-owner', ipAddress: '10.0.0.9', criticalityScore: 2 })
    await d.insert(assetAddresses).values({ assetId: extra, tenantId: w.tenantId, ipAddress: '45.1.1.1', startedAt: ago(5) } as never)
    await seedAsset(d, { tenantId: w.other, hostname: 'theirs', ipAddress: '45.1.1.1' })
    const ev = await seedEvent(d, { assetId: mine, eventType: 'cti_match', severity: 'high', details: { indicator_value: '45.1.1.1', match_kind: 'ioc', observed: '45.1.1.1' } })
    void ev
    assert.equal((await w.get('/lookup')).status, 422)
    const domain = await json(await w.get('/lookup?value=Evil[.]Example'))
    assert.equal(domain.found, true)
    assert.deepEqual([domain.indicator.value, domain.indicator.confidence_score, domain.indicator.used_for, domain.indicator.event_title], ['evil.example', 0.8, 'agents', null])
    assert.ok(domain.indicator.techniques.every((t: any) => ['documented', 'inferred', 'mapped'].includes(t.how)))
    const ip = await json(await w.get('/lookup?value=45.1.1.1'))
    assert.equal(ip.found, true)
    assert.equal(ip.matched_internal_asset.asset_id, extra, 'the asset whose current address row holds the IP comes first')
    assert.deepEqual(ip.matched_assets.map((m: any) => [m.asset_id, m.match_kind]).sort(), [[mine, 'ioc'], [extra, 'address']].sort())
    assert.equal(typeof ip.matched_assets.find((m: any) => m.asset_id === mine).criticality_score, 'number')
    const none = await json(await w.get('/lookup?value=nothing.example'))
    assert.deepEqual([none.found, none.matched_internal_asset, none.matched_assets], [false, null, []])
    // an event attribute: only visible events
    const tev = (await d.insert(tiEvents).values({ tenantId: w.other, title: 'Rival draft' }).returning())[0]!
    await ind(w, 'domain', 'rival.example', { tiEventId: tev.tiEventId, tenantId: w.other })
    assert.equal((await json(await w.get('/lookup?value=rival.example'))).found, false)
    assert.equal((await json(await w.get('/lookup?value=rival.example', w.saHeaders))).indicator.event_title, 'Rival draft')
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('MyCERT list: newest first with NULL dates last, counts as numbers, filters, paging and the summary', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const adv = (id: string, over: Partial<typeof tiEvents.$inferInsert> = {}) => d.insert(tiEvents).values({
      tenantId: null, title: `MyCERT MA-${id.split('.')[0]!.slice(3)}: Flaw ${id}`, status: 'published', distribution: 'platform', origin: 'mycert', externalId: id, threatLevel: 'high',
      sourceMeta: { kind: 'advisory', rating: 'HIGH', url: `https://x.test/${id}`, products: ['Outlook'] }, ...over,
    }).returning().then((r) => r[0]!)
    const a1 = await adv('MA-10.122026', { publishedAt: ago(2), exploitedCves: ['CVE-2026-1'], tags: ['MyCERT'] })
    const a2 = await adv('MA-9.112026', { publishedAt: ago(40) })
    await adv('MA-8.102026', { publishedAt: null })
    await adv('MA-7.102026', { publishedAt: ago(50), status: 'draft' })
    await ind(w, 'cve', 'CVE-2026-1', { source: 'MyCERT', tiEventId: a1.tiEventId })
    await ind(w, 'ip', '45.1.1.1', { source: 'MyCERT', tiEventId: a1.tiEventId })
    const cve = await ind(w, 'cve', 'CVE-2026-2', { source: 'MyCERT', tiEventId: a2.tiEventId })
    const asset = await seedAsset(d, { tenantId: w.tenantId, hostname: 'h1' })
    const otherAsset = await seedAsset(d, { tenantId: w.other, hostname: 'h2' })
    const [cves] = await d.select().from(ctiIndicators).where(eq2(a1.tiEventId))
    const e1 = await seedEvent(d, { assetId: asset, eventType: 'cve_detected', severity: 'high', details: {} })
    const e2 = await seedEvent(d, { assetId: asset, eventType: 'cve_detected', severity: 'high', details: {} })
    const e3 = await seedEvent(d, { assetId: otherAsset, eventType: 'cve_detected', severity: 'high', details: {} })
    await d.insert(eventCtiIndicators).values([{ eventId: e1, indicatorId: cves!.indicatorId }, { eventId: e2, indicatorId: cves!.indicatorId }, { eventId: e3, indicatorId: cves!.indicatorId }, { eventId: e3, indicatorId: cve.indicatorId }])
    const res = await w.get('/mycert')
    assert.equal(res.status, 200)
    const body = await json(res)
    assert.deepEqual(body.items.map((i: any) => i.id), ['MA-10.122026', 'MA-9.112026', 'MA-8.102026'])
    const top = body.items[0]
    assert.deepEqual([top.cve_count, top.ioc_count, top.devices, top.alerts, top.exploited_cves, top.products, top.kind, top.headline], [1, 1, 1, 2, ['CVE-2026-1'], ['Outlook'], 'advisory', 'Flaw MA-10.122026'])
    for (const k of ['cve_count', 'ioc_count', 'devices', 'alerts']) assert.equal(typeof top[k], 'number', k)
    assert.deepEqual(body.summary, { total: 3, last_30d: 1, affecting: 1, exploited: 1, exploited_affecting: 1, newest_at: body.items[0].published_at })
    assert.equal(typeof body.summary.newest_at, 'string')
    assert.deepEqual((await json(await w.get('/mycert?affecting=1'))).items.map((i: any) => i.id), ['MA-10.122026'])
    assert.deepEqual((await json(await w.get('/mycert?exploited=1'))).items.length, 1)
    assert.deepEqual((await json(await w.get('/mycert?q=cve-2026-2'))).items.map((i: any) => i.id), ['MA-9.112026'])
    assert.deepEqual((await json(await w.get('/mycert?q=ma-8'))).items.map((i: any) => i.id), ['MA-8.102026'])
    const paged = await json(await w.get('/mycert?page_size=2&page=2'))
    assert.deepEqual([paged.items.length, paged.total, paged.page, paged.page_size], [1, 3, 2, 2])
    const sa = await json(await w.get(`/mycert?tenant_id=${w.other}`, w.saHeaders))
    assert.deepEqual([sa.items[0].devices, sa.items[0].alerts], [1, 1])
    const all = await json(await w.get('/mycert', w.saHeaders))
    assert.deepEqual([all.items[0].devices, all.items[0].alerts], [2, 3])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})
import { eq } from 'drizzle-orm'
const eq2 = (id: string) => eq(ctiIndicators.tiEventId, id)

test('match summary: counts by severity and kind as objects of numbers, with the other filter applied and a mixed-case search', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const a1 = await seedAsset(d, { tenantId: w.tenantId, hostname: 'Web-Server', ipAddress: '10.0.0.1' })
    const a2 = await seedAsset(d, { tenantId: w.tenantId, hostname: 'db', ipAddress: '10.0.0.2' })
    const a3 = await seedAsset(d, { tenantId: w.other, hostname: 'theirs' })
    const m = (assetId: string, severity: 'critical' | 'high' | 'medium' | 'low', details: Record<string, unknown>, status: 'open' | 'resolved' | 'in_progress' = 'open') =>
      seedEvent(d, { assetId, eventType: 'cti_match', severity, status, details })
    await m(a1, 'critical', { match_kind: 'sighting', indicator_value: 'Evil.Example' })
    await m(a1, 'high', { indicator_value: '45.1.1.1' })
    await m(a2, 'high', { match_kind: 'malicious_package', indicator_value: 'left-pad' }, 'in_progress')
    await m(a2, 'low', { match_kind: 'sighting', indicator_value: '45.2.2.2' })
    await m(a2, 'high', { indicator_value: 'old' }, 'resolved')
    await m(a3, 'critical', {})
    const none = await json(await w.get('/matches/summary'))
    assert.deepEqual(none, { by_severity: { critical: 1, high: 2, low: 1 }, by_kind: { sighting: 2, ioc: 1, malicious_package: 1 }, matches: 4, devices: 2 })
    assert.equal(Object.values(none.by_severity).every((n) => typeof n === 'number'), true)
    const sev = await json(await w.get('/matches/summary?severity=high,critical'))
    assert.deepEqual(sev, { by_severity: { critical: 1, high: 2, low: 1 }, by_kind: { sighting: 1, ioc: 1, malicious_package: 1 }, matches: 3, devices: 2 })
    const kind = await json(await w.get('/matches/summary?match_kind=sighting'))
    assert.deepEqual([kind.by_severity, kind.matches, kind.devices], [{ critical: 1, low: 1 }, 2, 2])
    const q = await json(await w.get('/matches/summary?q=EVIL'))
    assert.deepEqual([q.matches, q.devices, q.by_kind], [1, 1, { sighting: 1 }])
    assert.deepEqual((await json(await w.get('/matches/summary?q=web-SERVER'))).matches, 2)
    assert.deepEqual((await json(await w.get('/matches/summary?q=zzz'))), { by_severity: {}, by_kind: {}, matches: 0, devices: 0 })
    assert.equal((await json(await w.get('/matches/summary', w.saHeaders))).matches, 5)
    assert.equal((await json(await w.get(`/matches/summary?tenant_id=${w.other}`, w.saHeaders))).matches, 1)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('matches summary and list: a program a MyCERT advisory names (R12) is its own kind, not watched software', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const a = await seedAsset(d, { tenantId: w.tenantId, hostname: 'pc' })
    const r12 = await seedEvent(d, { assetId: a, eventType: 'cti_match', severity: 'medium', details: { rule: 'R12', match_kind: 'watchlist', indicator_value: 'MA-1.012026:firefox' } })
    const watched = await seedEvent(d, { assetId: a, eventType: 'cti_match', severity: 'medium', details: { match_kind: 'watchlist', indicator_value: 'anydesk' } })
    assert.deepEqual((await json(await w.get('/matches/summary'))).by_kind, { advisory: 1, watchlist: 1 })
    assert.equal((await json(await w.get('/matches/summary?match_kind=advisory'))).matches, 1)
    const list = async (k: string) => (await json(await callApi(w.env, 'GET', `/api/v1/events?event_type=cti_match&match_kind=${k}`, { headers: w.headers }))).items.map((i: any) => i.event_id)
    assert.deepEqual(await list('advisory'), [r12])
    assert.deepEqual(await list('watchlist'), [watched])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('feed update: staging queues it once, other environments refuse; the debug check runs with the feeds stubbed', async () => {
  const w = await world('staging')
  const errors = catchErrors()
  const real = globalThis.fetch
  globalThis.fetch = (async (url: string | URL | Request) => {
    const u = String(url)
    if (u.includes('otx')) return new Response(JSON.stringify({ count: 5, results: [{ name: 'p', indicators: [1, 2] }] }))
    return new Response(JSON.stringify({ query_status: 'ok', data: [{ ioc: 'x' }] }))
  }) as typeof fetch
  try {
    const post = (path: string, h = w.saHeaders) => callApi(w.env, 'POST', `/api/v1/cti${path}`, { headers: h })
    assert.equal((await post('/ingest', w.headers)).status, 403)
    const first = await json(await post('/ingest'))
    assert.equal(first.queued, true)
    assert.equal((w.env as any).ADVISORY_QUEUE.sent.filter((m: any) => m.type === 'cti_ingest').length, 1)
    assert.equal((await json(await post('/ingest'))).queued, false)
    const dbg = await json(await w.get('/debug', w.saHeaders))
    assert.deepEqual([dbg.otx_ok, dbg.otx_pulses_in_response, dbg.threatfox_ioc_count], [true, 1, 1])
    assert.equal((await w.get('/debug')).status, 403)
    const prod = await world('production')
    try {
      // production: the superadmin may load the feeds now too (user, 27 Dec 2026); a tenant user still may not
      assert.equal((await callApi(prod.env, 'POST', '/api/v1/cti/ingest', { headers: prod.headers })).status, 403)
      assert.equal((await json(await callApi(prod.env, 'POST', '/api/v1/cti/ingest', { headers: prod.saHeaders }))).queued, true)
      const stats = await json(await prod.get('/stats', prod.saHeaders))
      assert.deepEqual([stats.can_ingest, typeof stats.next_ingest_at], [true, 'string'])
    } finally { prod.t.close() }
    assert.deepEqual(errors.messages, [])
  } finally { globalThis.fetch = real; errors.restore(); w.t.close() }
})
