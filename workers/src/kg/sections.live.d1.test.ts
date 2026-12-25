// The chat's live sections added for SLA performance, MyCERT, licences, feed freshness and one alert's facts, on D1.
// Each test seeds two companies and checks the section sees only the asking company's rows and stays within its cost.
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { PRESETS } from '../lib/actions'
import { ctiIndicators, dependencies, eventCtiIndicators, tiEvents } from '../db/schema.d1'
import { sectionCost, sectionsRunner } from './sections'
import { LAST_INGEST_KEY, ACTIVE_FEEDS } from '../services/cti'

before(() => { mock.method(console, 'error', () => {}); mock.method(console, 'log', () => {}) })
after(() => { mock.restoreAll() })

const DAY = 86_400_000
const ago = (ms: number) => new Date(Date.now() - ms)
const ALL_ACTIONS = [...new Set(PRESETS.flatMap(p => p.actions))]

async function world() {
  const t = await testDb()
  const env = testEnv(t, {})
  const A = await seedTenant(t.db)
  const B = await seedTenant(t.db)
  const web = await seedAsset(t.db, { tenantId: A, hostname: 'web-01', deviceType: 'server' } as never)
  const other = await seedAsset(t.db, { tenantId: B, hostname: 'web-b', deviceType: 'server' } as never)
  const user = { userId: 'u', role: 'tenant_user', tenantId: A, actions: ALL_ACTIONS }
  const count = async (f: () => Promise<unknown>) => { const s = t.stats.statements; const r = await f(); return { r, n: t.stats.statements - s } }
  return { t, env, A, B, web, other, user, count }
}

test('sla_performance: the summary and the first 10 breached alerts of this company only, within its cost', async () => {
  const w = await world()
  try {
    for (let i = 0; i < 12; i++) await seedEvent(w.t.db, { assetId: w.web, severity: 'critical', status: 'open', timestamp: ago(60 * DAY), firstSeen: ago(60 * DAY), details: {} } as never)
    await seedEvent(w.t.db, { assetId: w.other, severity: 'critical', status: 'open', timestamp: ago(60 * DAY), firstSeen: ago(60 * DAY), details: {} } as never)
    const { r, n } = await w.count(() => sectionsRunner(w.env, w.user, null)('sla_performance', {}))
    const out = r as any
    assert.equal(out.days, 30)
    assert.ok(out.totals && out.by_priority && out.weekly)
    assert.equal(out.list.kind, 'breached')
    assert.equal(out.list.total, 12)
    assert.equal(out.list.items.length, 10)
    assert.ok(out.list.items.every((i: any) => i.hostname === 'web-01'))
    assert.ok(n <= sectionCost('sla_performance'), `${n} statements`)
    const ninety = await sectionsRunner(w.env, w.user, null)('sla_performance', { value: '90d' }) as any
    assert.equal(ninety.days, 90)
    const noResp = await sectionsRunner(w.env, w.user, null)('sla_performance', { value: 'no_response' }) as any
    assert.equal(noResp.list.kind, 'no_response')
  } finally { w.t.close() }
})

test('mycert: summary and the newest advisories with this company\'s devices and alerts; value finds one; platform gets the summary only', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const adv = (id: string, over: Partial<typeof tiEvents.$inferInsert> = {}) => d.insert(tiEvents).values({
      tenantId: null, title: `MyCERT MA-${id.split('.')[0]!.slice(3)}: Flaw ${id}`, status: 'published', distribution: 'platform', origin: 'mycert', externalId: id, threatLevel: 'high',
      sourceMeta: { kind: 'advisory', url: `https://www.mycert.org.my/portal/advisory?id=${id}`, products: ['Outlook'] }, ...over,
    }).returning().then(r => r[0]!)
    const a1 = await adv('MA-10.122026', { publishedAt: ago(2 * DAY), exploitedCves: ['CVE-2026-1'] })
    const a2 = await adv('MA-9.112026', { publishedAt: ago(40 * DAY) })
    const [c1] = await d.insert(ctiIndicators).values({ indicatorType: 'cve', value: 'CVE-2026-1', source: 'MyCERT', tiEventId: a1.tiEventId } as never).returning()
    await d.insert(ctiIndicators).values({ indicatorType: 'cve', value: 'CVE-2026-2', source: 'MyCERT', tiEventId: a2.tiEventId } as never)
    const mine = await seedEvent(d, { assetId: w.web, eventType: 'cve_detected', severity: 'high', details: {} } as never)
    const theirs = await seedEvent(d, { assetId: w.other, eventType: 'cve_detected', severity: 'high', details: {} } as never)
    await d.insert(eventCtiIndicators).values([{ eventId: mine, indicatorId: c1!.indicatorId }, { eventId: theirs, indicatorId: c1!.indicatorId }])
    const run = sectionsRunner(w.env, w.user, null)
    const { r, n } = await w.count(() => run('mycert', {}))
    const out = r as any
    assert.deepEqual({ ...out.summary, newest_at: undefined }, { total: 2, last_30d: 1, affecting: 1, exploited: 1, exploited_affecting: 1, newest_at: undefined })
    assert.deepEqual(out.items.map((i: any) => i.id), ['MA-10.122026', 'MA-9.112026'])
    assert.deepEqual([out.items[0].devices, out.items[0].alerts, out.items[0].exploited_cves], [1, 1, ['CVE-2026-1']])
    assert.equal(out.items[0].url, 'https://www.mycert.org.my/portal/advisory?id=MA-10.122026')
    assert.equal('_cves' in out.items[0], false)
    assert.ok(n <= sectionCost('mycert'), `${n} statements`)
    assert.deepEqual((await run('mycert', { value: 'MA-9.112026' }) as any).items.map((i: any) => i.id), ['MA-9.112026'])
    assert.deepEqual((await run('mycert', { value: 'cve-2026-1' }) as any).items.map((i: any) => i.id), ['MA-10.122026'])
    assert.deepEqual((await run('mycert', { value: 'zzz' }) as any).items, [])
    const platform = { userId: 'p', role: 'superadmin', tenantId: null, actions: ALL_ACTIONS }
    const all = await sectionsRunner(w.env, platform, null)('mycert', {}) as any
    assert.equal(all.summary.total, 2)
    assert.equal('items' in all, false)
    // a Platform Superadmin with this company picked gets the company view, value included
    const picked = await sectionsRunner(w.env, platform, w.A)('mycert', { value: 'MA-9.112026' }) as any
    assert.deepEqual(picked.items.map((i: any) => i.id), ['MA-9.112026'])
    const noCti = { ...w.user, actions: ['alert.view'] }
    assert.match(String((await sectionsRunner(w.env, noCti, null)('mycert', {}) as any).error), /cannot see/)
  } finally { w.t.close() }
})

test('licences: copyleft and unknown packages of this company only, counted per class, with totals; value narrows; sbom.view', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const pc = await seedAsset(d, { tenantId: w.A, hostname: 'pc-01', deviceType: 'workstation' } as never)
    await d.insert(dependencies).values([
      { assetId: w.web, name: 'readline', version: '8.2', licenses: ['GPL-3.0-only'] },
      { assetId: pc, name: 'readline', version: '8.2', licenses: ['GPL-3.0-only'] },
      { assetId: w.web, name: 'glibc', version: '2.39', licenses: ['LGPL-2.1-or-later'] },
      { assetId: w.web, name: 'mystery', version: '1.0', licenses: null },
      { assetId: w.web, name: 'blank', version: '1.0', licenses: ['NOASSERTION'] },
      { assetId: w.web, name: 'left-pad', version: '1.3.0', licenses: ['MIT'] },
      { assetId: w.other, name: 'theirs-gpl', version: '1.0', licenses: ['AGPL-3.0-only'] },
    ] as never)
    const run = sectionsRunner(w.env, w.user, null)
    const { r, n } = await w.count(() => run('licences', {}))
    const out = r as any
    assert.deepEqual(out.totals, { packages: 5, devices: 2 })
    assert.deepEqual(out.classes, { copyleft_strong: { packages: 1, devices: 2 }, copyleft_weak: { packages: 1, devices: 1 }, unknown: { packages: 2, devices: 1 } })
    assert.deepEqual(out.items[0], { package: 'readline', version: '8.2', licences: ['GPL-3.0-only'], class: 'copyleft_strong', devices: 2 })
    assert.equal(out.items.length, 4)
    assert.ok(!JSON.stringify(out).includes('theirs-gpl'))
    assert.ok(!JSON.stringify(out).includes('left-pad'))
    assert.ok(n <= sectionCost('licences'), `${n} statements`)
    assert.deepEqual((await run('licences', { value: 'gpl-3.0-only' }) as any).items.map((i: any) => i.package), ['readline'])
    assert.deepEqual((await run('licences', { value: 'glibc' }) as any).items.map((i: any) => i.package), ['glibc'])
    // the word a model naturally passes finds the GPL packages, not an empty list beside a non-zero count
    assert.ok((await run('licences', { value: 'GPL' }) as any).items.some((i: any) => i.package === 'readline'))
    const noSbom = { ...w.user, actions: ['alert.view', 'cti.view'] }
    assert.match(String((await sectionsRunner(w.env, noSbom, null)('licences', {}) as any).error), /cannot see/)
    const platform = { userId: 'p', role: 'superadmin', tenantId: null, actions: ALL_ACTIONS }
    assert.deepEqual(await sectionsRunner(w.env, platform, null)('licences', {}), { error: 'Pick an organisation to see this.' })
  } finally { w.t.close() }
})

test('licences: a fleet with thousands of unlicensed packages still counts its GPL ones (RPM names too)', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const devices = [w.web]
    for (let i = 0; i < 9; i++) devices.push(await seedAsset(d, { tenantId: w.A, hostname: `host-${i}`, deviceType: 'server' } as never))
    // 5,200 packages with no licence (as Syft leaves many OS and Windows packages), stored before the GPL ones
    const blank = Array.from({ length: 5200 }, (_, i) => ({ assetId: devices[i % devices.length]!, name: `nolicence-${i}`, version: '1', licenses: null }))
    for (let i = 0; i < blank.length; i += 20) await d.insert(dependencies).values(blank.slice(i, i + 20) as never)
    await d.insert(dependencies).values([
      { assetId: w.web, name: 'bash', version: '5.1', licenses: ['GPLv3+'] },
      { assetId: devices[1]!, name: 'bash', version: '5.1', licenses: ['GPLv3+'] },
      { assetId: w.web, name: 'readline', version: '8.2', licenses: ['GPL-3.0-only'] },
    ] as never)
    const { r, n } = await w.count(() => sectionsRunner(w.env, w.user, null)('licences', {}))
    const out = r as any
    assert.deepEqual(out.classes.copyleft_strong, { packages: 2, devices: 2 })
    assert.deepEqual(out.classes.unknown, { packages: 5200, devices: 10 })
    assert.deepEqual(out.items.slice(0, 2).map((i: any) => [i.package, i.devices]), [['bash', 2], ['readline', 1]])
    assert.equal(out.truncated, undefined)
    assert.ok(n <= sectionCost('licences'), `${n} statements`)
  } finally { w.t.close() }
})

test('threat_feed: when each active feed last loaded, from the feed-health record; none recorded is null, not an error', async () => {
  const w = await world()
  try {
    const run = sectionsRunner(w.env, w.user, null)
    const before = await run('threat_feed', {}) as any
    assert.deepEqual(before.feeds, ACTIVE_FEEDS.map(source => ({ source, ok: null, last_ok_at: null })))
    assert.equal(before.last_ingest_at, null)
    await w.env.KV_CACHE.put(LAST_INGEST_KEY, JSON.stringify({ at: '2026-12-24T00:00:00.000Z', feeds: { ThreatFox: { ok: true, count: 9, last_ok_at: '2026-12-24T00:00:00.000Z' } } }))
    const { r, n } = await w.count(() => run('threat_feed', { value: 'evil.example' }))
    const out = r as any
    assert.deepEqual(out.feeds.find((f: any) => f.source === 'ThreatFox'), { source: 'ThreatFox', ok: true, last_ok_at: '2026-12-24T00:00:00.000Z' })
    assert.equal(out.last_ingest_at, '2026-12-24T00:00:00.000Z')
    assert.ok(n + 1 <= sectionCost('threat_feed'), `${n} statements plus one KV read`)
  } finally { w.t.close() }
})

test('alert_facts: one alert of this company with only the triage, malware and match facts; another company\'s is not found; no id counts AI triage', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const triage = (closed: boolean, exploitability = 'not_affected') => ({ exploitability, justification: null, confidence: 'high', reason: 'only in a test fixture', model: 'm', run: 'r', at: new Date().toISOString(), input_hash: 'h', cve_count: 2, closed })
    const mine = await seedEvent(d, { assetId: w.web, eventType: 'cve_detected', severity: 'high', status: 'accepted_risk', resolutionNote: 'AI triage: not affected',
      details: { ai_triage: triage(true), malware: true, malware_scope: 'version', package_name: 'left-pad', raw: 'SECRET-ish blob' } } as never)
    await seedEvent(d, { assetId: w.web, eventType: 'cve_detected', severity: 'high', details: { ai_triage: triage(false, 'affected') } } as never)
    await seedEvent(d, { assetId: w.web, eventType: 'cve_detected', severity: 'high', details: { ai_triage: { ...triage(true), at: new Date(Date.now() - 40 * DAY).toISOString() } } } as never)
    const theirs = await seedEvent(d, { assetId: w.other, eventType: 'cve_detected', severity: 'high', details: { ai_triage: triage(true) } } as never)
    const run = sectionsRunner(w.env, w.user, null)
    const { r, n } = await w.count(() => run('alert_facts', { value: mine }))
    const a = (r as any).alert
    assert.equal(a.event_id, mine)
    assert.equal(a.status, 'accepted_risk')
    assert.equal(a.resolution_note, 'AI triage: not affected')
    assert.deepEqual(a.ai_triage, { verdict: 'not_affected', confidence: 'high', reason: 'only in a test fixture', closed: true, at: a.ai_triage.at })
    assert.deepEqual([a.malware, a.malware_scope, a.match_kind, a.rule, a.package], [true, 'version', null, null, 'left-pad'])
    assert.ok(!JSON.stringify(r).includes('SECRET-ish'))
    assert.ok(n <= sectionCost('alert_facts'), `${n} statements`)
    assert.deepEqual(await run('alert_facts', { value: theirs }), { error: 'Alert not found' })
    assert.deepEqual(await run('alert_facts', { value: 'not-a-uuid' }), { error: 'Alert not found' })
    const counts = await run('alert_facts', {}) as any
    assert.deepEqual(counts.ai_triage_30d, { not_affected: { closed: 1, marked: 0 }, affected: { closed: 0, marked: 1 } })
    const platform = { userId: 'p', role: 'superadmin', tenantId: null, actions: ALL_ACTIONS }
    assert.deepEqual(await sectionsRunner(w.env, platform, null)('alert_facts', {}), { error: 'Pick an organisation to see this.' })
  } finally { w.t.close() }
})
