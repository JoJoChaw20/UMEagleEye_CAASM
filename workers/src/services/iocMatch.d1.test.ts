// services/iocMatch.ts on D1. Expected values come from the Postgres SQL of 27cd9d1: the CTE with its INSERT / UPDATE ... RETURNING
// (ins, upd, res, log), the regexes and inet ranges of the asset side, the substring() reads of the indicator side.
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq, sql, type SQL } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import {
  assetAddresses, assets, assetSoftware, auditLogs, ctiIndicators, cveFindings, dependencies, eventCtiIndicators, events, tenants, tiEvents,
} from '../db/schema.d1'
import { findMatches, isPublicIpv4, matchIocs, matchSql, refreshIntelAlerts, type MatchScope } from './iocMatch'
import { KEV_SOURCE, matchableSql, sharedBySql } from './threatIntel'
import { MAX_LIKE_PATTERN_BYTES, jsonList, rows, type Decode } from '../db/d1Sql'
import { CONFIDENCE_LEVEL_SQL } from '../lib/confidence'
import { urlHostSql } from './ctiSql'
import type { DB } from '../db/client'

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

// ── Differential test: the matching query before the 19 Dec 2026 rewrite (URL host list built per pair, suffix scan per domain,
// one statement over every asset) is kept below as the oracle. The new findMatches must return the same rows for every scope.
interface OldRow {
  asset_id: string; itype: string; ivalue: string; matched_on: string; observed: string; kind: string; sev: number
  sources: string[]; titles: string[]; event_ids: string[]; shared_by: string[]
}
const OLD_DECODE = { sev: 'int', sources: 'json', titles: 'json', event_ids: 'json', shared_by: 'json' } satisfies Decode<OldRow>
function oldAssetScope(scope: MatchScope): SQL {
  if ('assetIds' in scope) return scope.assetIds.length ? sql`a.asset_id IN ${jsonList(scope.assetIds)}` : sql`false`
  if ('assetId' in scope) return sql`a.asset_id = ${scope.assetId}`
  if ('tenantId' in scope) return sql`a.tenant_id = ${scope.tenantId}`
  return sql`true`
}
const OLD_CONF = sql.raw(CONFIDENCE_LEVEL_SQL)
function oldSql(scope: MatchScope): SQL {
  const assetScope = oldAssetScope
  const CONF = OLD_CONF
  const inScope = assetScope(scope)
  const visibleTo = (alias: string) => matchableSql(sql.raw(`${alias}.tenant_id`))
  const sharedBy = (alias: string) => sharedBySql(sql.raw(`${alias}.tenant_id`))

  // the name followed by a space and more ("MOVEit Transfer 2023"): a pattern made of the indicator's own value, with the escape Postgres read it with.
  // D1 refuses a LIKE pattern over 50 bytes (and the whole statement with it), so a longer name is compared as plain text: the
  // name and a space, any case (a _ or % in such a name is then a literal). CASE evaluates only the branch it picks.
  const likeThenMore = sql`lower(so.name) LIKE lower(c.sw_name) || ' %' ESCAPE '\\'` // d1-lint-ok: the pattern is the indicator's value, not a column
  const nameThenMore = sql`(CASE WHEN length(CAST(lower(c.sw_name) || ' %' AS BLOB)) <= ${sql.raw(String(MAX_LIKE_PATTERN_BYTES))} THEN ${likeThenMore}
    ELSE substr(lower(so.name), 1, length(c.sw_name) + 1) = lower(c.sw_name) || ' ' END)`
  // What matches now. Public IPv4 is checked on the result (isPublicIpv4): an `ip` match's value is the address itself.
  return sql`
    WITH RECURSIVE s AS (
      SELECT a.asset_id, a.tenant_id, a.ip_address, a.hostname FROM assets a WHERE ${inScope}
    ),
    -- What each asset shows: IPs, full hostnames (and their parent domains), software.
    ips AS (
      SELECT DISTINCT asset_id, tenant_id, ip FROM (
        SELECT s.asset_id, s.tenant_id, s.ip_address AS ip FROM s
        UNION ALL
        SELECT s.asset_id, s.tenant_id, ad.ip_address FROM s
        JOIN asset_addresses ad ON ad.asset_id = s.asset_id AND ad.ended_at IS NULL
      ) x
      WHERE ip IS NOT NULL
    ),
    -- a name of letters, digits and hyphens in two or more dot-separated labels, with one dot at the end at most
    hosts AS (
      SELECT h.asset_id, h.tenant_id, lower(h.name) AS host FROM (
        SELECT s.asset_id, s.tenant_id, s.hostname,
               CASE WHEN s.hostname GLOB '*.' THEN substr(s.hostname, 1, length(s.hostname) - 1) ELSE s.hostname END AS name
        FROM s
      ) h
      WHERE h.hostname NOT GLOB '*[^A-Za-z0-9.-]*' AND h.hostname NOT GLOB '.*' AND h.hostname NOT GLOB '*..*' AND h.name GLOB '*.*'
    ),
    suffixes(asset_id, tenant_id, host, name) AS (            -- mail.company.my -> mail.company.my, company.my
      SELECT asset_id, tenant_id, host, host FROM hosts
      UNION ALL
      SELECT asset_id, tenant_id, host, substr(name, instr(name, '.') + 1) FROM suffixes
      WHERE instr(substr(name, instr(name, '.') + 1), '.') > 0
    ),
    soft AS (
      SELECT s.asset_id, s.tenant_id, 'software' AS matched_on, sw.name AS name, sw.version AS version FROM s
      JOIN asset_software sw ON sw.asset_id = s.asset_id
      UNION ALL
      SELECT s.asset_id, s.tenant_id, 'package', d.name, d.version FROM s
      JOIN dependencies d ON d.asset_id = s.asset_id
    ),
    url_iocs AS (
      SELECT c.*, ${urlHostSql(sql`c.value`)} AS url_host
      FROM cti_indicators c WHERE c.indicator_type = 'url'
    ),
    -- "name" or "@scope/name", then an optional "@version" (the rest of the value)
    sw_parts AS (
      SELECT c.*, CASE WHEN substr(c.value, 1, 1) = '@' THEN '@' ELSE '' END AS pre,
             CASE WHEN substr(c.value, 1, 1) = '@' THEN substr(c.value, 2) ELSE c.value END AS body
      FROM cti_indicators c WHERE c.indicator_type = 'software'
    ),
    sw_iocs AS (
      SELECT p.*,
             CASE WHEN instr(p.body, '@') = 0 THEN (CASE WHEN p.body <> '' THEN p.pre || p.body END)
                  WHEN instr(p.body, '@') > 1 THEN p.pre || substr(p.body, 1, instr(p.body, '@') - 1) END AS sw_name,
             CASE WHEN instr(p.body, '@') > 1 THEN NULLIF(substr(p.body, instr(p.body, '@') + 1), '') END AS sw_version
      FROM sw_parts p
    ),
    hit AS (
      SELECT ips.asset_id, ips.tenant_id, c.indicator_type AS itype, c.value AS ivalue,
             'ip' AS matched_on, ips.ip AS observed, 'ioc' AS kind, c.source, c.ti_event_id, te.title, te.threat_level AS level,
             ${CONF} AS conf_level, ${sharedBy('ips')} AS shared_by
      FROM ips JOIN cti_indicators c ON c.indicator_type = 'ip' AND c.value = ips.ip
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE ${visibleTo('ips')}
      UNION ALL
      SELECT sx.asset_id, sx.tenant_id, 'domain', c.value, 'hostname', sx.host, 'ioc', c.source, c.ti_event_id, te.title, te.threat_level, ${CONF}, ${sharedBy('sx')}
      FROM suffixes sx JOIN cti_indicators c ON c.indicator_type = 'domain' AND c.value = sx.name
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE ${visibleTo('sx')}
      UNION ALL
      SELECT h.asset_id, h.tenant_id, 'url', c.value, 'hostname', h.host, 'ioc', c.source, c.ti_event_id, te.title, te.threat_level, ${CONF}, ${sharedBy('h')}
      FROM hosts h JOIN url_iocs c ON c.url_host = h.host
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE ${visibleTo('h')}
      UNION ALL
      SELECT so.asset_id, so.tenant_id, 'software', c.value, so.matched_on,
             so.name || COALESCE(' ' || so.version, ''), 'watchlist', c.source, c.ti_event_id, te.title, te.threat_level, ${CONF}, ${sharedBy('so')}
      FROM soft so
      JOIN sw_iocs c ON c.indicator_type = 'software'
        AND (lower(so.name) = lower(c.sw_name) OR ${nameThenMore})
        -- a version is the value's version or a release under it (2.14 covers 2.14.1); compared case-sensitively
        AND (c.sw_version IS NULL
             OR so.version = c.sw_version
             OR substr(so.version, 1, length(c.sw_version) + 1) = c.sw_version || '.')
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE ${visibleTo('so')}
    )
    -- One alert per (asset, indicator): its severity is the highest any source gives it
    -- (feed entries by their confidence, lib/confidence.ts: high, medium or low; events: their
    -- threat level, one step up for IOCs).
    SELECT asset_id, itype, ivalue,
           min(matched_on) AS matched_on, min(observed) AS observed, min(kind) AS kind,
           max(CASE WHEN ti_event_id IS NULL THEN conf_level
                    ELSE (CASE level WHEN 'high' THEN 4 WHEN 'medium' THEN 3 ELSE 2 END) END
               - CASE WHEN kind = 'watchlist' AND ti_event_id IS NOT NULL AND level = 'high' THEN 1 ELSE 0 END) AS sev,
           json_group_array(DISTINCT COALESCE(title, source)) AS sources,
           json_group_array(DISTINCT title) FILTER (WHERE title IS NOT NULL) AS titles,
           json_group_array(DISTINCT ti_event_id) FILTER (WHERE ti_event_id IS NOT NULL) AS event_ids,
           -- the other tenants whose shared events name it ("Shared by", services/threatIntel.ts)
           json_group_array(DISTINCT shared_by) FILTER (WHERE shared_by IS NOT NULL) AS shared_by
    FROM hit GROUP BY asset_id, itype, ivalue
  `

}

const oldFound = (db: DB, scope: MatchScope) => rows<OldRow>(db, oldSql(scope), OLD_DECODE)
const norm = (list: OldRow[]) => list.map((r) => JSON.stringify({
  ...r, sources: [...r.sources].sort(), titles: [...r.titles].sort(), event_ids: [...r.event_ids].sort(), shared_by: [...r.shared_by].sort(),
})).sort()

async function edgeWorld() {
  const t = testDb()
  const d = t.db
  const tenantA = await seedTenant(d, { name: 'Diff A' })
  const tenantB = await seedTenant(d, { name: 'Diff B' })
  const tenantC = await seedTenant(d, { name: 'Diff C' })
  const mk = (tenantId: string, hostname: string | null, ipAddress: string | null = null) => seedAsset(d, { tenantId, hostname, ipAddress })
  const ids = {
    web: await mk(tenantA, 'Mail.Corp.Example.', '45.33.32.156'),        // upper case, one dot at the end
    deep: await mk(tenantA, 'a.b.c.d.example.org'),                       // four suffixes
    plain: await mk(tenantA, 'lab', '10.1.1.1'),                          // no dot: never a host
    ipHost: await mk(tenantA, '8.8.4.4', '8.8.4.4'),                      // the hostname is an address
    bad: await mk(tenantA, 'bad_host.corp.example'),                      // underscore: not a hostname
    dots: await mk(tenantA, 'x..corp.example'),                           // empty label
    lead: await mk(tenantA, '.corp.example'),
    none: await mk(tenantA, null),
    evil: await mk(tenantB, 'host.evil.example', '91.198.174.192'),
    again: await mk(tenantB, 'mail.corp.example'),
    quiet: await mk(tenantC, 'quiet.nothing.invalid', '10.9.9.9'),
  }
  await d.insert(assetAddresses).values({ assetId: ids.web, tenantId: tenantA, ipAddress: '91.198.174.192' })
  await d.insert(assetSoftware).values([{ assetId: ids.web, name: 'MOVEit Transfer 2023', version: '2023.1' }, { assetId: ids.evil, name: 'left_pad tools', version: '1' }])
  await d.insert(dependencies).values([
    { assetId: ids.web, name: 'log4j-core', version: '2.14.1', packageManager: 'maven' }, { assetId: ids.deep, name: '@ctrl/tinycolor', version: '4.1.0', packageManager: 'npm' },
    { assetId: ids.again, name: 'log4j-core', version: '2.15.0', packageManager: 'maven' },
  ])
  const feed = (indicatorType: typeof ctiIndicators.$inferInsert['indicatorType'], value: string, over: Partial<typeof ctiIndicators.$inferInsert> = {}) =>
    d.insert(ctiIndicators).values({ source: 'ThreatFox', confidenceScore: '0.80', indicatorType, value, ...over })
  for (const ip of ['45.33.32.156', '91.198.174.192', '10.1.1.1', '8.8.4.4']) await feed('ip', ip)
  for (const dom of ['mail.corp.example', 'corp.example', 'example', 'org', 'example.org', 'c.d.example.org', 'a.b.c.d.example.org', 'CORP.EXAMPLE', 'evil.example', 'nothing.invalid.']) await feed('domain', dom)
  for (const h of ['a1b2c3d4e5f60718293a4b5c6d7e8f90', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']) await feed('hash', h)
  for (const url of [
    'http://mail.corp.example/payload', 'http://user@mail.corp.example/', 'http://user:pw@mail.corp.example/x', 'http://mail.corp.example:8080/x',
    'HTTP://MAIL.CORP.EXAMPLE/X', 'https://Mail.Corp.Example?q=1', 'http://mail.corp.example#frag', 'http://mail.corp.example./', 'ftp://other.example/',
    'http://8.8.4.4/bot', 'http://8.8.4.4:81/bot', 'http://a.b.c.d.example.org/', 'http://corp.example/', 'mail.corp.example/no-scheme', '://mail.corp.example/',
    '1http://mail.corp.example/', 'ht tp://mail.corp.example/', 'http:///nohost', 'http://lab/', 'http://host.evil.example/a', 'http://host.evil.example/b',
  ]) await feed('url', url)
  // events: a published one of tenant A, a published one of tenant B (shared with nobody), a draft one
  const ev = async (tenantId: string, title: string, status: 'published' | 'draft', values: Array<[typeof ctiIndicators.$inferInsert['indicatorType'], string]>, level: 'high' | 'low' = 'high') => {
    const [e] = await d.insert(tiEvents).values({ tenantId, title, status, threatLevel: level }).returning()
    for (const [indicatorType, value] of values) await d.insert(ctiIndicators).values({ source: `Event: ${title}`, indicatorType, value, tiEventId: e!.tiEventId, tenantId })
    return e!
  }
  await ev(tenantA, 'A published', 'published', [['domain', 'corp.example'], ['url', 'http://mail.corp.example/evt'], ['software', 'MOVEit Transfer'], ['software', 'log4j-core@2.14']])
  await ev(tenantB, 'B published', 'published', [['domain', 'evil.example'], ['url', 'http://host.evil.example/evt'], ['software', 'log4j-core'], ['ip', '91.198.174.192']], 'low')
  await ev(tenantB, 'B draft', 'draft', [['domain', 'corp.example'], ['software', 'left_pad']])
  return { t, d, tenantA, tenantB, tenantC, ids }
}

test('differential: findMatches returns exactly the rows the old single query did, for every scope and chunk size', async () => {
  const w = await edgeWorld()
  try {
    const all = Object.values(w.ids)
    const scopes: Array<[string, MatchScope]> = [
      ['all', { all: true }], ['tenant A', { tenantId: w.tenantA }], ['tenant B', { tenantId: w.tenantB }], ['quiet tenant C', { tenantId: w.tenantC }],
      ['one asset', { assetId: w.ids.web }], ['asset without a hostname', { assetId: w.ids.none }], ['host list', { assetIds: [w.ids.web, w.ids.again, w.ids.deep, 'no-such-asset'] }],
      ['all ids', { assetIds: all }], ['empty list', { assetIds: [] }], ['unknown tenant', { tenantId: 'nope' }],
    ]
    for (const [name, scope] of scopes) {
      const expected = norm(await oldFound(w.d, scope))
      for (const chunk of [1, 2, 3, 200]) {
        assert.deepEqual(norm(await findMatches(w.d, scope, chunk)), expected, `${name}, chunk ${chunk}`)
      }
    }
    // the data is not trivial: every branch, and the edge cases, are in the answer
    const everything = await oldFound(w.d, { all: true })
    const has = (itype: string, ivalue: string, asset: string) => everything.some((r) => r.itype === itype && r.ivalue === ivalue && r.asset_id === asset)
    assert.ok(has('url', 'http://mail.corp.example/payload', w.ids.web), 'url')
    assert.ok(has('url', 'http://user@mail.corp.example/', w.ids.web) === false, 'userinfo: the host read stops at the @')
    assert.ok(has('url', 'http://mail.corp.example:8080/x', w.ids.web), 'port')
    assert.ok(has('url', 'HTTP://MAIL.CORP.EXAMPLE/X', w.ids.web), 'upper case')
    assert.ok(has('url', 'http://8.8.4.4/bot', w.ids.ipHost), 'host is an address')
    assert.ok(has('url', 'http://mail.corp.example./', w.ids.web) === false, 'trailing dot on the URL host')
    assert.ok(has('domain', 'corp.example', w.ids.web) && has('domain', 'mail.corp.example', w.ids.web) && has('domain', 'org', w.ids.deep) === false, 'suffixes')
    assert.ok(has('domain', 'example.org', w.ids.deep) && has('domain', 'a.b.c.d.example.org', w.ids.deep), 'deep suffixes')
    assert.ok(everything.some((r) => r.itype === 'ip') && everything.some((r) => r.itype === 'software'), 'ip and software/package')
    assert.ok(!everything.some((r) => r.asset_id === w.ids.quiet), 'nothing for the quiet tenant')
    assert.ok(!everything.some((r) => [w.ids.plain, w.ids.bad, w.ids.dots, w.ids.lead, w.ids.none].includes(r.asset_id) && r.matched_on === 'hostname'), 'no hostname match for a name without two valid labels')
  } finally { w.t.close() }
})

test('differential: matchIocs writes the same alerts the old query asked for, whatever the chunk size, and a scoped run stays in its tenant', async () => {
  for (const chunk of [1, 3, 200]) {
    const w = await edgeWorld()
    try {
      const wantedKeys = (await oldFound(w.d, { all: true })).filter((r) => r.itype !== 'ip' || isPublicIpv4(r.ivalue)).map((r) => `${r.asset_id}|${r.itype}|${r.ivalue}`).sort()
      const scoped = await matchIocs(w.d, { tenantId: w.tenantA }, { chunk })
      const tenantAAssets = new Set(Object.entries(w.ids).filter(([k]) => ['web', 'deep', 'plain', 'ipHost', 'bad', 'dots', 'lead', 'none'].includes(k)).map(([, v]) => v))
      const afterScoped = await matches(w.t)
      assert.ok(afterScoped.length > 0 && afterScoped.every((e) => tenantAAssets.has(e.assetId)), 'a tenant-scoped run writes only for its own assets')
      assert.equal(scoped.created, afterScoped.length)
      const full = await matchIocs(w.d, { all: true }, { chunk })
      const got = (await matches(w.t)).map((e) => `${e.assetId}|${detail(e).indicator_type}|${detail(e).indicator_value}`).sort()
      assert.deepEqual(got, wantedKeys, `chunk ${chunk}`)
      assert.equal(full.created + scoped.created, wantedKeys.length)
      assert.deepEqual(await matchIocs(w.d, { all: true }, { chunk }), { created: 0, reopened: 0, resolved: 0 }, 'a second run changes nothing')
    } finally { w.t.close() }
  }
})

test('chunk boundaries: 199, 200, 201 and 400 assets lose and repeat no match, at the real chunk size', async () => {
  for (const n of [0, 1, 199, 200, 201, 400]) {
    const t = testDb()
    try {
      const d = t.db
      const tenant = await seedTenant(d, { name: `T${n}` })
      const other = await seedTenant(d, { name: `O${n}` })
      for (let i = 0; i < n; i += 15) {          // 6 parameters a row, 100 a statement
        await d.insert(assets).values(Array.from({ length: Math.min(15, n - i) }, (_, k) => ({ assetId: `a${String(i + k).padStart(4, '0')}`, tenantId: tenant, hostname: `h${i + k}.corp.example` })))
      }
      await seedAsset(d, { tenantId: other, hostname: 'x.corp.example' })
      await d.insert(ctiIndicators).values([
        { source: 'ThreatFox', indicatorType: 'domain', value: 'corp.example' }, { source: 'ThreatFox', indicatorType: 'url', value: 'http://h0.corp.example/p' },
      ])
      if (n > 1) await d.insert(ctiIndicators).values({ source: 'ThreatFox', indicatorType: 'url', value: `http://h${n - 1}.corp.example/p` })
      const result = await matchIocs(d, { tenantId: tenant })
      const expectUrls = n === 0 ? 0 : n === 1 ? 1 : 2
      assert.deepEqual(result, { created: n + expectUrls, reopened: 0, resolved: 0 }, `${n} assets`)
      const rowsNow = await matches(t)
      assert.equal(new Set(rowsNow.map((e) => `${e.assetId}|${detail(e).indicator_type}|${detail(e).indicator_value}`)).size, rowsNow.length, 'no alert twice')
      assert.ok(await t.db.select().from(assets).where(eq(assets.tenantId, other)).then((r) => r.every((a) => !rowsNow.some((e) => e.assetId === a.assetId))), 'the other tenant is untouched')
      const everyone = await matchIocs(d, { all: true })
      assert.deepEqual(everyone, { created: 1, reopened: 0, resolved: 0 }, 'the other tenant\'s one asset, once')
    } finally { t.close() }
  }
})

test('plan: the URL host list is built once and the asset side drives the join; the domain lookup uses idx_cti_type_value', async () => {
  const w = await edgeWorld()
  try {
    const plan = async (q: SQL) => (await w.d.all<{ detail: string }>(sql`EXPLAIN QUERY PLAN ${q}`)).map((r) => r.detail)
    const oldPlan = await plan(oldSql({ all: true }))
    const newPlan = await plan(matchSql({ all: true }, Object.values(w.ids)))
    const branches = (rowsOf: string[]) => rowsOf.join('\n').split('UNION ALL').map((x) => x.split('\n'))
    // old: the URL branch walks every URL indicator, scans every asset inside it and evaluates the host read per (URL, asset) pair
    const oldUrl = branches(oldPlan).find((b) => b.some((r) => /CO-ROUTINE r$/.test(r)))!
    assert.ok(oldUrl.some((r) => /^SCAN a$/.test(r)) && oldUrl.some((r) => /CORRELATED SCALAR SUBQUERY/.test(r)), 'old URL branch: ' + oldUrl.join(' | '))
    assert.ok(!oldPlan.some((r) => /MATERIALIZE url_hosts/.test(r)))
    // new: the host list is materialized (each URL's host read once), the assets are reached by key, and the URLs by an automatic index on the host
    assert.ok(newPlan.some((r) => /^MATERIALIZE url_hosts$/.test(r)), newPlan.join('\n'))
    const newUrl = branches(newPlan).find((b) => b.some((r) => /SEARCH uh USING AUTOMATIC .*INDEX \(url_host=\?\)/.test(r)))!
    assert.ok(newUrl && !newUrl.some((r) => /^SCAN a$/.test(r)), 'no asset scan in the URL branch: ' + newPlan.join('\n'))
    assert.ok(newUrl.some((r) => /^SEARCH a USING INDEX/.test(r)), 'assets by key: ' + newUrl.join(' | '))
    // domains: the asset's suffixes drive, each looked up by (type, value); before: the whole domain list, scanning the suffixes per domain
    const oldDomain = branches(oldPlan).find((b) => b.some((r) => /^SCAN sx$/.test(r)))!
    const newDomain = branches(newPlan).find((b) => b.some((r) => /^SCAN sx$/.test(r)))!
    assert.ok(oldDomain.some((r) => /idx_cti_type_value \(indicator_type=\?\)$/.test(r)) && oldDomain.indexOf('SCAN sx') > oldDomain.findIndex((r) => /SEARCH c USING INDEX idx_cti_type_value/.test(r)), 'old domain: ' + oldDomain.join(' | '))
    assert.ok(newDomain.some((r) => /SEARCH c USING INDEX idx_cti_type_value \(indicator_type=\? AND value=\?\)/.test(r)) && newDomain.indexOf('SCAN sx') < newDomain.findIndex((r) => /SEARCH c USING INDEX/.test(r)), 'new domain: ' + newDomain.join(' | '))
  } finally { w.t.close() }
})

test('findMatches: a chunk of 0, a negative or NaN behaves like a chunk of 1 and terminates', async () => {
  const w = await edgeWorld()
  try {
    const scope: MatchScope = { assetIds: [w.ids.web, w.ids.again] }
    const expected = norm(await findMatches(w.d, scope, 1))
    for (const chunk of [0, -5, Number.NaN]) assert.deepEqual(norm(await findMatches(w.d, scope, chunk)), expected, `chunk ${chunk}`)
  } finally { w.t.close() }
})
