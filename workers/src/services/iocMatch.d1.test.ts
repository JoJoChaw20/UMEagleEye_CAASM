// services/iocMatch.ts on D1. Expected values come from the Postgres SQL of 27cd9d1: the CTE with its INSERT / UPDATE ... RETURNING
// (ins, upd, res, log), the regexes and inet ranges of the asset side, the substring() reads of the indicator side.
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import {
  assetAddresses, assetSoftware, auditLogs, ctiIndicators, cveFindings, dependencies, eventCtiIndicators, events, tenants, tiEvents,
} from '../db/schema.d1'
import { isPublicIpv4, matchIocs, refreshIntelAlerts } from './iocMatch'
import { KEV_SOURCE } from './threatIntel'

type T = ReturnType<typeof testDb>

const matches = (t: T) => t.db.select().from(events).where(eq(events.eventType, 'cti_match'))
const detail = (e: { details: unknown }) => e.details as Record<string, any>
const byValue = async (t: T) => Object.fromEntries((await matches(t)).map((e) => [`${detail(e).indicator_type}:${detail(e).indicator_value}`, e]))

async function world() {
  const t = testDb()
  const d = t.db
  const tenantA = await seedTenant(d, { name: 'Tenant A' })
  const tenantB = await seedTenant(d, { name: 'Tenant B' })
  const web = await seedAsset(d, { tenantId: tenantA, hostname: 'Mail.Corp.Example.', ipAddress: '45.33.32.156', criticalityScore: 5 })
  const lab = await seedAsset(d, { tenantId: tenantA, hostname: 'lab', ipAddress: '10.1.1.1' })
  const b1 = await seedAsset(d, { tenantId: tenantB, hostname: 'host.evil.example', ipAddress: '10.2.2.2' })
  await d.insert(assetAddresses).values({ assetId: web, tenantId: tenantA, ipAddress: '91.198.174.192' })                       // a current address
  await d.insert(assetAddresses).values({ assetId: web, tenantId: tenantA, ipAddress: '104.16.0.1', endedAt: new Date() })     // an old one: not used
  await d.insert(assetSoftware).values({ assetId: web, name: 'MOVEit Transfer 2023', version: '2023.1' })
  await d.insert(dependencies).values({ assetId: web, name: 'log4j-core', version: '2.14.1', packageManager: 'maven' })
  const feed = (over: Partial<typeof ctiIndicators.$inferInsert> & { value: string; indicatorType: typeof ctiIndicators.$inferInsert['indicatorType'] }) =>
    d.insert(ctiIndicators).values({ source: 'ThreatFox', confidenceScore: '0.80', ...over })
  await feed({ indicatorType: 'ip', value: '45.33.32.156' })
  await feed({ indicatorType: 'ip', value: '91.198.174.192', confidenceScore: '0.40' })
  await feed({ indicatorType: 'ip', value: '10.1.1.1' })                                  // a private address: never matches
  await feed({ indicatorType: 'ip', value: '104.16.0.1' })                                // on an address that ended: no
  await feed({ indicatorType: 'domain', value: 'corp.example', confidenceScore: '0.60' })
  await feed({ indicatorType: 'url', value: 'http://mail.corp.example/payload' })
  await feed({ indicatorType: 'url', value: 'http://user@mail.corp.example/' })           // the host read stops at the @: 'user'
  await feed({ indicatorType: 'url', value: 'ftp://other.example/' })
  return { t, d, tenantA, tenantB, web, lab, b1 }
}
type W = Awaited<ReturnType<typeof world>>

async function watched(w: W, title: string, values: string[], over: Partial<typeof tiEvents.$inferInsert> = {}) {
  const [ev] = await w.d.insert(tiEvents).values({ tenantId: w.tenantA, title, status: 'published', threatLevel: 'high', ...over }).returning()
  for (const value of values) {
    await w.d.insert(ctiIndicators).values({ source: `Event: ${title}`, indicatorType: 'software', value, tiEventId: ev!.tiEventId, tenantId: ev!.tenantId })
  }
  return ev!
}

test('ioc match opens one event per new asset-indicator pair and reopens a resolved one, with an audit row each', async () => {
  const w = await world()
  try {
    const d = w.d
    await watched(w, 'MOVEit zero-day', ['MOVEit Transfer', 'log4j-core@2.14'])
    const first = await matchIocs(d, { all: true })
    assert.deepEqual(first, { created: 6, reopened: 0, resolved: 0 })
    const got = await byValue(w.t)
    assert.deepEqual(Object.keys(got).sort(), [
      'domain:corp.example', 'ip:45.33.32.156', 'ip:91.198.174.192', 'software:MOVEit Transfer', 'software:log4j-core@2.14', 'url:http://mail.corp.example/payload',
    ])
    const ip = got['ip:45.33.32.156']!
    assert.deepEqual([ip.assetId, ip.severity, ip.status, ip.occurrences], [w.web, 'high', 'open', 1])
    assert.deepEqual(detail(ip), {
      indicator_type: 'ip', indicator_value: '45.33.32.156', matched_on: 'ip', observed: '45.33.32.156', match_kind: 'ioc', rule: 'R5',
      sources: ['ThreatFox'], ti_event_titles: [], ti_event_ids: [], shared_by: [],
    })
    assert.equal(got['ip:91.198.174.192']!.severity, 'low', 'a feed entry at 40% confidence is a weak match')
    assert.equal(got['domain:corp.example']!.severity, 'medium', '60%: likely')
    assert.deepEqual([detail(got['domain:corp.example']!).matched_on, detail(got['domain:corp.example']!).observed], ['hostname', 'mail.corp.example'])
    assert.equal(detail(got['url:http://mail.corp.example/payload']!).rule, 'R5')
    const moveit = got['software:MOVEit Transfer']!
    assert.equal(moveit.severity, 'high', 'a high-level event on a watchlist is one step down from critical')
    assert.deepEqual([detail(moveit).match_kind, detail(moveit).rule, detail(moveit).matched_on, detail(moveit).observed, detail(moveit).sources, detail(moveit).ti_event_titles],
      ['watchlist', 'R6', 'software', 'MOVEit Transfer 2023 2023.1', ['MOVEit zero-day'], ['MOVEit zero-day']])
    const log4j = got['software:log4j-core@2.14']!
    assert.deepEqual([detail(log4j).matched_on, detail(log4j).observed], ['package', 'log4j-core 2.14.1'], '2.14 covers 2.14.1')
    assert.equal(detail(log4j).ti_event_ids.length, 1)
    assert.equal((await d.select().from(auditLogs).where(eq(auditLogs.actionType, 'alert_auto'))).length, 0, 'opening an alert is not logged')
    // links to the indicators each open alert is about
    assert.equal((await d.select().from(eventCtiIndicators)).length, 6)

    // the same again: nothing new, nothing changed
    assert.deepEqual(await matchIocs(d, { all: true }), { created: 0, reopened: 0, resolved: 0 })
    assert.equal((await matches(w.t)).length, 6)

    // a resolved alert comes back when the indicator matches again, with its audit row
    await d.update(events).set({ status: 'resolved', resolvedAt: new Date(), resolvedBy: null, resolutionNote: 'fixed' }).where(eq(events.eventId, ip.eventId))
    const back = await matchIocs(d, { all: true })
    assert.deepEqual(back, { created: 0, reopened: 1, resolved: 0 })
    const [reopened] = await d.select().from(events).where(eq(events.eventId, ip.eventId))
    assert.deepEqual([reopened!.status, reopened!.occurrences, reopened!.resolvedAt, reopened!.resolutionNote, reopened!.reopenCount],
      ['open', 2, null, 'Reopened: the indicator matches this asset again', 1])
    assert.ok(reopened!.reopenedAt instanceof Date, 'the events trigger stamped the reopen')
    const logs = await d.select().from(auditLogs).where(eq(auditLogs.actionType, 'alert_auto'))
    assert.equal(logs.length, 1)
    assert.deepEqual([logs[0]!.userId, logs[0]!.tenantId, logs[0]!.targetEntity, logs[0]!.previousState, logs[0]!.newState],
      [null, w.tenantA, ip.eventId, { status: 'resolved' }, { status: 'open', note: 'the indicator matches this asset again' }])

    // an indicator that goes away: its alert is resolved by matching, with an audit row; a false positive stays closed
    await d.delete(ctiIndicators).where(eq(ctiIndicators.value, 'corp.example'))
    await d.update(events).set({ status: 'false_positive' }).where(eq(events.eventId, got['ip:91.198.174.192']!.eventId))
    await d.delete(ctiIndicators).where(eq(ctiIndicators.value, '91.198.174.192'))
    const gone = await matchIocs(d, { all: true })
    assert.deepEqual(gone, { created: 0, reopened: 0, resolved: 1 })
    const [closed] = await d.select().from(events).where(eq(events.eventId, got['domain:corp.example']!.eventId))
    assert.deepEqual([closed!.status, closed!.resolutionNote], ['resolved', 'Auto-resolved: the indicator no longer matches (removed, unpublished, or the asset changed)'])
    assert.ok(closed!.resolvedAt instanceof Date)
    assert.equal((await d.select().from(events).where(eq(events.eventId, got['ip:91.198.174.192']!.eventId)))[0]!.status, 'false_positive')
    const logs2 = await d.select().from(auditLogs).where(and(eq(auditLogs.actionType, 'alert_auto'), eq(auditLogs.targetEntity, closed!.eventId)))
    assert.deepEqual(logs2.map((l) => [l.previousState, l.newState]), [[{ status: 'open' }, { status: 'resolved', note: 'the indicator no longer matches (removed, unpublished, or the asset changed)' }]])
    // its link is gone with it; the open ones keep theirs
    assert.equal((await d.select().from(eventCtiIndicators).where(eq(eventCtiIndicators.eventId, closed!.eventId))).length, 0)
    assert.deepEqual(await matchIocs(d, { all: true }), { created: 0, reopened: 0, resolved: 0 })
  } finally { w.t.close() }
})

test('matching leaves sightings, malicious packages and public addresses alone, and refreshes details only when they differ', async () => {
  const w = await world()
  try {
    const d = w.d
    const mk = (kind: string) => seedEvent(d, { assetId: w.web, eventType: 'cti_match', severity: 'critical', details: { indicator_type: 'ip', indicator_value: '1.1.1.1', match_kind: kind } })
    const others = [await mk('sighting'), await mk('malicious_package'), await mk('public_address')]
    assert.deepEqual(await matchIocs(d, { all: true }), { created: 4, reopened: 0, resolved: 0 })
    for (const id of others) assert.equal((await d.select().from(events).where(eq(events.eventId, id)))[0]!.status, 'open')
    // an existing alert whose stored details miss a key is refreshed (jsonb ||): the old keys stay, severity follows the indicator
    const ip = (await byValue(w.t))['ip:45.33.32.156']!
    await d.update(events).set({ details: { ...detail(ip), extra: 'kept', sources: ['Old'] }, severity: 'low', lastSeen: new Date(Date.now() - 86_400_000) }).where(eq(events.eventId, ip.eventId))
    const before = (await d.select().from(events).where(eq(events.eventId, ip.eventId)))[0]!
    assert.deepEqual(await matchIocs(d, { all: true }), { created: 0, reopened: 0, resolved: 0 }, 'a refresh is not a create, reopen or resolve')
    const after = (await d.select().from(events).where(eq(events.eventId, ip.eventId)))[0]!
    assert.deepEqual([detail(after).extra, detail(after).sources, after.severity, after.occurrences], ['kept', ['ThreatFox'], 'high', 1])
    assert.ok(after.lastSeen.getTime() > before.lastSeen.getTime())
  } finally { w.t.close() }
})

test('a tenant sees a published event of its own, a platform one, and a shared one only once it opts in', async () => {
  const w = await world()
  try {
    const d = w.d
    const [shared] = await d.insert(tiEvents).values({ tenantId: w.tenantA, title: 'Shared phishing', status: 'published', distribution: 'all_tenants', threatLevel: 'medium' }).returning()
    await d.insert(ctiIndicators).values({ source: 'Event: Shared phishing', indicatorType: 'domain', value: 'evil.example', tiEventId: shared!.tiEventId, tenantId: w.tenantA })
    const [draft] = await d.insert(tiEvents).values({ tenantId: w.tenantB, title: 'Draft', status: 'draft' }).returning()
    await d.insert(ctiIndicators).values({ source: 'Event: Draft', indicatorType: 'domain', value: 'host.evil.example', tiEventId: draft!.tiEventId, tenantId: w.tenantB })
    assert.deepEqual(await matchIocs(d, { tenantId: w.tenantB }), { created: 0, reopened: 0, resolved: 0 })
    await d.update(tenants).set({ sharedEventAlerts: true }).where(eq(tenants.tenantId, w.tenantB))
    assert.deepEqual(await matchIocs(d, { tenantId: w.tenantB }), { created: 1, reopened: 0, resolved: 0 })
    const [m] = await d.select().from(events).where(eq(events.assetId, w.b1))
    assert.deepEqual([m!.severity, detail(m!).shared_by, detail(m!).sources, detail(m!).observed], ['high', ['Tenant A'], ['Shared phishing'], 'host.evil.example'])
    assert.equal(detail(m!).ti_event_ids[0], shared!.tiEventId)
    // the tenant opts out again: its alert is resolved
    await d.update(tenants).set({ sharedEventAlerts: false }).where(eq(tenants.tenantId, w.tenantB))
    assert.deepEqual(await matchIocs(d, { tenantId: w.tenantB }), { created: 0, reopened: 0, resolved: 1 })
  } finally { w.t.close() }
})

test('scopes: one asset, a list of assets (over 100 ids), an empty list, a tenant', async () => {
  const w = await world()
  try {
    const d = w.d
    assert.deepEqual(await matchIocs(d, { assetIds: [] }), { created: 0, reopened: 0, resolved: 0 })
    const ids = [...Array.from({ length: 150 }, () => crypto.randomUUID()), w.web]
    assert.equal((await matchIocs(d, { assetIds: ids })).created, 4)
    assert.deepEqual(await matchIocs(d, { assetId: w.web }), { created: 0, reopened: 0, resolved: 0 })
    assert.deepEqual(await matchIocs(d, { tenantId: w.tenantA }), { created: 0, reopened: 0, resolved: 0 })
    // the asset changes: an alert for evidence it no longer shows is resolved when only that asset is matched
    await d.update(dependencies).set({ version: '9.9' }).where(eq(dependencies.assetId, w.web))
    await watched(w, 'Log4j', ['log4j-core@2.14'])
    assert.deepEqual(await matchIocs(d, { assetId: w.web }), { created: 0, reopened: 0, resolved: 0 })
    await d.delete(ctiIndicators).where(eq(ctiIndicators.value, '45.33.32.156'))
    assert.deepEqual(await matchIocs(d, { tenantId: w.tenantB }), { created: 0, reopened: 0, resolved: 0 }, 'another tenant\'s run leaves it')
    assert.deepEqual(await matchIocs(d, { tenantId: w.tenantA }), { created: 0, reopened: 0, resolved: 1 })
  } finally { w.t.close() }
})

test('hostnames: case and a trailing dot are folded, a name that is not a host never matches, domains match from any parent', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const names = ['A.B.C.Example.COM.', 'x_y.example.com', 'single', 'bad..example.com', '.lead.example.com', 'trail..', 'ok-host.example.com', 'ünï.example.com']
    const ids: Record<string, string> = {}
    for (const hostname of names) ids[hostname] = await seedAsset(d, { tenantId: tenant, hostname })
    for (const value of ['example.com', 'c.example.com', 'b.c.example.com', 'a.b.c.example.com', 'com', 'single', 'x_y.example.com', 'bad..example.com', 'ok-host.example.com']) {
      await d.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType: 'domain', value, confidenceScore: '0.90' })
    }
    await matchIocs(d, { tenantId: tenant })
    const seen: Record<string, string[]> = {}
    for (const e of await matches(t)) (seen[e.assetId] ??= []).push(detail(e).indicator_value)
    assert.deepEqual((seen[ids['A.B.C.Example.COM.']!] ?? []).sort(), ['a.b.c.example.com', 'b.c.example.com', 'c.example.com', 'example.com'])
    assert.deepEqual(seen[ids['ok-host.example.com']!]!.sort(), ['example.com', 'ok-host.example.com'])
    for (const bad of ['x_y.example.com', 'single', 'bad..example.com', '.lead.example.com', 'trail..', 'ünï.example.com']) assert.equal(seen[ids[bad]!], undefined, bad)
  } finally { t.close() }
})

test('software: the name or the name and a space, case folded; a version or a release under it; a scoped package', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const asset = await seedAsset(d, { tenantId: tenant, hostname: 'sw' })
    await d.insert(assetSoftware).values([
      { assetId: asset, name: 'Microsoft Edge', version: '120.0.1' }, { assetId: asset, name: 'microsoft edge update', version: '1.3' },
      { assetId: asset, name: 'Edgewise', version: '1' },
    ])
    await d.insert(dependencies).values([
      { assetId: asset, name: '@ctrl/tinycolor', version: '4.1.0', packageManager: 'npm' }, { assetId: asset, name: 'tinycolor', version: '4.1.0', packageManager: 'npm' },
      { assetId: asset, name: 'left_pad', version: '1.0', packageManager: 'npm' },
    ])
    const [ev] = await d.insert(tiEvents).values({ tenantId: tenant, title: 'Watch', status: 'published', threatLevel: 'medium' }).returning()
    const values = ['Microsoft Edge', 'MICROSOFT EDGE@120', 'Microsoft Edge@12', '@ctrl/tinycolor@4.1.0', '@ctrl/tinycolor@4.2', 'tinycolor@', '@', '@@x', 'left_pad']
    for (const value of values) await d.insert(ctiIndicators).values({ source: 'Event: Watch', indicatorType: 'software', value, tiEventId: ev!.tiEventId, tenantId: tenant })
    await matchIocs(d, { tenantId: tenant })
    const found = (await matches(t)).map((e) => `${detail(e).indicator_value} -> ${detail(e).observed}`).sort()
    assert.deepEqual(found, [
      '@ctrl/tinycolor@4.1.0 -> @ctrl/tinycolor 4.1.0',
      'Microsoft Edge -> Microsoft Edge 120.0.1',      // one alert per value: the two programs it names are folded, the least name shown
      'MICROSOFT EDGE@120 -> Microsoft Edge 120.0.1',
      'left_pad -> left_pad 1.0',
      'tinycolor@ -> tinycolor 4.1.0',
    ].sort())
    for (const e of await matches(t)) assert.equal(e.severity, 'high', 'an event at medium level is rank 3, high, and the watchlist step down is only for high-level events')
  } finally { t.close() }
})

test('public IPv4 only: private, loopback, CGNAT, documentation, multicast and malformed addresses never match', () => {
  for (const ip of ['8.8.8.8', '45.33.32.156', '172.32.0.1', '100.63.255.255', '100.128.0.1', '198.20.0.1', '192.0.3.1', '255.255.255.255']) {
    assert.equal(isPublicIpv4(ip), ip !== '255.255.255.255', ip)
  }
  for (const ip of ['10.0.0.1', '127.0.0.1', '172.16.5.5', '172.31.255.255', '192.168.1.1', '169.254.1.1', '100.64.0.1', '100.127.255.255', '192.0.2.5',
    '198.18.0.1', '198.19.255.255', '198.51.100.9', '203.0.113.9', '224.0.0.1', '240.0.0.1', '0.1.2.3', '256.1.1.1', '1.2.3', '1.2.3.4.5', '::1', '', 'a.b.c.d', '01.2.3.4']) {
    assert.equal(isPublicIpv4(ip), false, ip)
  }
})

test('refreshIntelAlerts runs the CVE refresh, the matching and the public address check, and reports what changed', async () => {
  const w = await world()
  try {
    const d = w.d
    const pkg = await seedEvent(d, { assetId: w.web, eventType: 'cve_detected', severity: 'high', details: { shape: 'package' } })
    await d.insert(cveFindings).values({ eventId: pkg, assetId: w.web, cveId: 'CVE-2024-0001', packageName: 'openssl', severity: 'high' })
    await d.insert(ctiIndicators).values({ source: KEV_SOURCE, indicatorType: 'cve', value: 'CVE-2024-0001' })
    const change = await refreshIntelAlerts(d, { tenantId: w.tenantA })
    assert.deepEqual([change.opened, change.reopened, change.resolved], [4, 0, 0])
    assert.ok(change.marked >= 1)
    assert.equal(change.total, change.opened + change.reopened + change.resolved + change.marked)
    assert.deepEqual(await refreshIntelAlerts(d, { tenantId: w.tenantA }), { total: 0, opened: 0, reopened: 0, resolved: 0, marked: 0 })
    // one asset: no public address check
    const one = await refreshIntelAlerts(d, { assetId: w.web })
    assert.equal(one.total, 0)
  } finally { w.t.close() }
})

// D1 refuses a LIKE pattern over 50 bytes: one long software indicator name made the single matchIocs statement throw, so no
// IP, domain, URL or software match ran for any tenant. Over 50 bytes the name is matched as plain text (a prefix and a space).
test('software: a name longer than D1\'s LIKE pattern limit still matches, and every other match still runs', async () => {
  const w = await world()
  try {
    const d = w.d
    const long = 'Microsoft Visual C++ 2015-2022 Redistributable (x64) - Extended Runtime'      // 72 bytes
    await d.insert(assetSoftware).values([
      { assetId: w.web, name: `${long.toUpperCase()} 14.38.33130`, version: '14.38' },             // the name and a space, any case
      { assetId: w.lab, name: `${long}X 1`, version: '2' },                                       // not the name and a space
      { assetId: w.lab, name: 'leftXpad tools', version: '3' },
    ])
    await watched(w, 'Long names', [long, 'left_pad'])
    const result = await matchIocs(d, { tenantId: w.tenantA })
    assert.ok(result)
    const found = (await matches(w.t)).map((e) => `${detail(e).indicator_value} -> ${detail(e).observed}`).sort()
    assert.ok(found.includes(`${long} -> ${long.toUpperCase()} 14.38.33130 14.38`), found.join('\n'))
    assert.ok(!found.some((f) => f.includes(`${long}X`)), found.join('\n'))
    assert.ok(found.includes('left_pad -> leftXpad tools 3'), 'a short name keeps LIKE, and its _ wildcard, as on Neon')
    for (const v of ['45.33.32.156', 'corp.example', 'http://mail.corp.example/payload']) {
      assert.ok(found.some((f) => f.startsWith(`${v} -> `)), `${v} still matches: ${found.join('\n')}`)
    }
  } finally { w.t.close() }
})
