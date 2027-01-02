// The events routes (routes/events.ts) on D1, with lib/concerns.ts, lib/alertSignals.ts and lib/eventStatus.ts behind them.
// Expected values come from the Postgres SQL of 1d84635 (count(*)::int, date_trunc, ILIKE, extract(epoch), filter, make_interval).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { advisories, assetDrift, assetRelationships, assets, auditLogs, cveFindings, ctiIndicators, eventCtiIndicators, events, tenants, tiEvents } from '../db/schema.d1'
import { buildBaseline } from '../services/drift'
import { UNSEEN_NOTE } from '../services/alertHygiene'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const ago = (ms: number) => new Date(Date.now() - ms)
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as any

async function world() {
  const t = testDb()
  const env = testEnv(t, { REPORTS_BUCKET: { get: async () => null } as never })
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'web-01', ipAddress: '10.0.0.5', deviceType: 'server', criticalityScore: 5, isInternetFacing: true })
  const otherAsset = await seedAsset(t.db, { tenantId: other, hostname: 'other-01', ipAddress: '10.9.0.5' })
  const call = (method: string, path: string, body?: unknown, h = headers) => callApi(env, method, `/api/v1/events${path}`, { headers: h, body })
  return { t, env, tenantId, other, userId, headers, saHeaders, assetId, otherAsset, call }
}
type W = Awaited<ReturnType<typeof world>>
const ev = (w: W, over: Record<string, unknown> = {}) => seedEvent(w.t.db, { assetId: w.assetId, eventType: 'exposure', severity: 'medium', details: {}, ...over } as never)

test('events triage list sorts by composite_risk_score numerically, 10.00 above 9.80', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const nine = await ev(w, { eventType: 'cve_detected', severity: 'high', compositeRiskScore: '9.80' })
    const ten = await ev(w, { eventType: 'cve_detected', severity: 'high', compositeRiskScore: '10.00' })
    const none = await ev(w, { eventType: 'cve_detected', severity: 'high' })          // NULL score: ranked by severity
    const res = await w.call('GET', '?sort=priority')
    assert.equal(res.status, 200)
    const body = await json(res)
    // an alert with no composite score is ranked by its severity (67 + 15), above the scored ones, as before
    assert.deepEqual(body.items.map((i: any) => i.event_id), [none, ten, nine])
    const top = body.items[1]
    assert.equal(top.composite_risk_score, 10)
    assert.equal(body.items[2].composite_risk_score, 9.8)
    assert.equal(body.items.find((i: any) => i.event_id === none).composite_risk_score, null)
    assert.deepEqual([typeof top.priority_score, typeof top.tier, typeof top.rank_score, typeof top.sla_hours, typeof top.asset_criticality],
      ['number', 'number', 'number', 'number', 'number'])
    assert.equal(top.asset_internet_facing, true)
    assert.equal(top.priority_score, 2000 + 10 + 15, 'tier 3, score 10 + 15 for an internet-facing server')
    assert.equal(top.tier, 3)
    assert.match(top.due_at, ISO)
    assert.equal(top.due_status, 'on_track')
    assert.equal(top.reopen_count, 0)
    assert.equal(top.has_advisory, false)
    assert.equal(typeof body.total, 'number')
    assert.equal(body.total, 3)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('list filters: status, severity, type, sighting, match kind, age, overdue, tier, due, assignee, scope, search (mixed case), package, concern, closed=unreviewed', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const hot = await seedAsset(d, { tenantId: w.tenantId, hostname: 'Mail-Server', ipAddress: '10.0.0.9', deviceType: 'workstation', isInternetFacing: false })
    const e = {
      open: await ev(w),
      progress: await ev(w, { status: 'in_progress', assignedTo: w.userId }),
      resolved: await ev(w, { status: 'resolved', resolvedAt: ago(DAY) }),
      unseen: await ev(w, { eventType: 'new_device', status: 'resolved', resolvedAt: ago(DAY), resolutionNote: UNSEEN_NOTE }),
      critical: await ev(w, { severity: 'critical' }),
      sighting: await ev(w, { eventType: 'cti_match', severity: 'high', details: { match_kind: 'sighting' } }),
      watch: await ev(w, { eventType: 'cti_match', severity: 'high', details: { match_kind: 'watchlist' } }),
      ioc: await ev(w, { eventType: 'cti_match', severity: 'low', details: {} }),
      old: await ev(w, { eventType: 'new_device', firstSeen: ago(40 * DAY) }),
      day2: await ev(w, { eventType: 'config_change', firstSeen: ago(2 * DAY) }),
      kev: await ev(w, { eventType: 'cve_detected', severity: 'high', details: { kev: true, package_name: 'OpenSSL', cve_id: 'CVE-2024-9' }, compositeRiskScore: '9.00' }),
      soon: await ev(w, { eventType: 'new_device', severity: 'low', firstSeen: ago(160 * HOUR) }),
      pkg: await ev(w, { eventType: 'cve_detected', details: { package_name: 'zlib', shape: 'package' } }),
      mailEv: await ev(w, { assetId: hot, eventType: 'port_opened', details: { port: 23 } }),
      foreign: await seedEvent(d, { assetId: w.otherAsset, eventType: 'exposure', severity: 'medium' }),
    }
    await d.insert(cveFindings).values({ eventId: e.pkg, assetId: w.assetId, cveId: 'CVE-2023-4863', packageName: 'zlib', severity: 'high' })
    let lastQs = ''
    const ids = async (qs: string, h = w.headers) => (lastQs = qs, await json(await w.call('GET', qs, undefined, h))).items.map((i: any) => i.event_id as string).sort()
    const same = (list: string[], want: string[]) => assert.deepEqual(list, [...want].sort(), lastQs)
    same(await ids('?status=open&page_size=200'), [e.open, e.critical, e.sighting, e.watch, e.ioc, e.old, e.day2, e.kev, e.soon, e.pkg, e.mailEv, e.progress])
    same(await ids('?status=closed'), [e.resolved, e.unseen])
    same(await ids('?status=in_progress,resolved'), [e.progress, e.resolved, e.unseen])
    same(await ids('?severity=critical'), [e.critical])
    same(await ids('?event_type=cti_sighting'), [e.sighting])
    same(await ids('?event_type=cti_match'), [e.sighting, e.watch, e.ioc])
    same(await ids('?match_kind=sighting,watchlist'), [e.sighting, e.watch])
    same(await ids('?match_kind=ioc'), [e.ioc])
    same(await ids('?age=gt30'), [e.old])
    same(await ids('?age=d1_3'), [e.day2])
    same(await ids('?tier=2'), [e.kev])
    same(await ids('?tier=1'), [e.sighting])
    // due within the next 7 days and not overdue: derived from each open alert's own due_at
    const all = (await json(await w.call('GET', '?status=open&page_size=200'))).items
    const horizon = Date.now() + 7 * DAY
    const due7 = all.filter((i: any) => i.due_at && Date.parse(i.due_at) >= Date.now() && Date.parse(i.due_at) <= horizon).map((i: any) => i.event_id as string)
    assert.ok(due7.includes(e.soon) && due7.length > 1 && due7.length < all.length)
    same(await ids('?due=7d'), due7)
    // tier_max=3: P1-P3 only, the P4 reviews left out; the same tiers the list reports
    const fixes = all.filter((i: any) => i.tier <= 3).map((i: any) => i.event_id as string)
    assert.ok(fixes.includes(e.kev) && !fixes.includes(e.soon) && fixes.length < all.length)
    same(await ids('?status=open&tier_max=3&page_size=200'), fixes)
    // exclude_type: the listed types left out (unknown names ignored)
    const notCti = all.filter((i: any) => i.event_type !== 'cti_match').map((i: any) => i.event_id as string)
    assert.ok(notCti.length > 0 && notCti.length < all.length)
    same(await ids('?status=open&exclude_type=cti_match&page_size=200'), notCti)
    same(await ids('?status=open&exclude_type=nonsense&page_size=200'), all.map((i: any) => i.event_id as string))
    same(await ids('?assigned_to=me'), [e.progress])
    same(await ids(`?assigned_to=${w.userId}`), [e.progress])
    const unassigned = await ids('?assigned_to=unassigned')
    assert.ok(unassigned.includes(e.open) && !unassigned.includes(e.progress))
    same(await ids('?internet_facing=true&event_type=port_opened'), [])
    same(await ids('?device_type=workstation'), [e.mailEv])
    same(await ids(`?asset_id=${hot}`), [e.mailEv])
    same(await ids(`?since=${ago(3 * DAY).toISOString()}&event_type=config_change,new_device`), [e.day2, e.unseen])
    same(await ids('?package=zlib'), [e.pkg])
    same(await ids('?closed=unreviewed'), [e.unseen])
    same(await ids('?concern=new_devices&status=open'), [e.old, e.soon])
    same(await ids('?concern=exposed_services'), [e.critical])
    same(await ids('?concern=threat_intel'), [e.sighting, e.ioc])
    // exploited or likely only: the KEV package, not watched software
    same(await ids('?concern=exploitable'), [e.kev])
    same(await ids('?concern=identity'), [])
    // search is case-insensitive over host, IP, CVE id, a package's CVE finding and package names
    same(await ids('?q=mail-SERVER'), [e.mailEv])
    same(await ids('?q=10.0.0.9'), [e.mailEv])
    same(await ids('?q=cve-2024-9'), [e.kev])
    same(await ids('?q=cve-2023-4863'), [e.pkg])
    same(await ids('?q=openssl'), [e.kev])
    same(await ids('?q=ZLIB'), [e.pkg])
    // overdue: a 7-day review alert first seen 40 days ago is past due; the fresh ones are not
    same(await ids('?overdue=true'), [e.old])
    // other tenants never leak; a superadmin may choose
    assert.equal((await ids('?page_size=200')).includes(e.foreign), false)
    assert.deepEqual(await ids(`?tenant_id=${w.other}`, w.saHeaders), [e.foreign])
    // paging
    const p2 = await json(await w.call('GET', '?page=2&page_size=5&sort=priority'))
    assert.equal(p2.items.length, 5)
    assert.equal(p2.page, 2)
    assert.equal(p2.total, 14)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('due=soon lists open alerts in the last quarter of their window', async () => {
  const w = await world()
  try {
    const soon = await ev(w, { eventType: 'new_device', severity: 'low', firstSeen: ago(160 * HOUR) })   // review 168 h: 8 h left, inside the last 42 h
    await ev(w, { eventType: 'new_device', severity: 'low', firstSeen: ago(10 * HOUR) })
    await ev(w, { eventType: 'new_device', severity: 'low', firstSeen: ago(200 * HOUR) })               // overdue, not "soon"
    const body = await json(await w.call('GET', '?due=soon'))
    assert.deepEqual(body.items.map((i: any) => i.event_id), [soon])
    assert.equal(body.items[0].due_status, 'due_soon')
  } finally { w.t.close() }
})

test('stats/summary: counts, tiers, trend, aging, risk average, MTTR and concerns, with number types', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    await ev(w, { eventType: 'cve_detected', severity: 'critical', compositeRiskScore: '9.25', details: { kev: true } })
    await ev(w, { eventType: 'cve_detected', severity: 'high', compositeRiskScore: '7.10' })
    await ev(w, { eventType: 'cti_match', severity: 'high', details: { match_kind: 'sighting' } })
    await ev(w, { eventType: 'new_device', severity: 'low', firstSeen: ago(40 * DAY) })
    await ev(w, { eventType: 'exposure', severity: 'medium', status: 'in_progress', firstSeen: ago(2 * HOUR) })
    await ev(w, { severity: 'low', status: 'resolved', firstSeen: ago(5 * HOUR), resolvedAt: ago(2 * HOUR) })   // 3 h
    await ev(w, { severity: 'low', status: 'resolved', firstSeen: ago(10 * HOUR), resolvedAt: ago(2 * HOUR) }) // 8 h  -> mean 5.5
    await ev(w, { severity: 'low', status: 'false_positive', firstSeen: ago(3 * DAY), resolvedAt: ago(DAY) })
    await seedEvent(w.t.db, { assetId: w.otherAsset, eventType: 'exposure', severity: 'critical' })
    await w.t.db.update(tenants).set({ slaPolicy: { critical: 10 } }).where(eq(tenants.tenantId, w.tenantId))
    const res = await w.call('GET', '/stats/summary')
    assert.equal(res.status, 200)
    const s = await json(res)
    assert.deepEqual(s.by_status, { open: 4, in_progress: 1, resolved: 2, false_positive: 1, accepted_risk: 0 })
    assert.deepEqual(s.by_severity, { low: 1, medium: 1, high: 2, critical: 1 })
    assert.deepEqual(s.by_tier, { 1: 1, 2: 1, 3: 2, 4: 1 })
    assert.deepEqual(s.by_type, { cve_detected: 2, cti_match: 1, new_device: 1, exposure: 1, cti_sighting: 1 })
    assert.equal(s.total_alerts, 5)
    assert.equal(s.open_total, 5)
    assert.equal(s.total_critical, 1)
    assert.equal(s.avg_risk_score, 8.2, 'round((9.25 + 7.10) / 2 = 8.175, 1) half away from zero')
    assert.equal(s.new_7d, 7)
    assert.equal(s.resolved_7d, 3)
    assert.equal(s.mttr_hours, 5.5)
    assert.equal(s.sla_breaches, 1, 'the 40-day-old review alert')
    assert.equal(s.sla_policy.critical, 10)
    assert.equal(s.sla_policy.high, 720)
    assert.equal(s.resolution_rate, Math.round((3 / 7) * 100), '3 closed of the 7 first seen in 30 days')
    assert.equal(s.daily_trend.length, 7)
    assert.equal(s.daily_trend.at(-1).date, new Date().toISOString().slice(5, 10))
    assert.ok(s.daily_trend.reduce((n: number, d: any) => n + d.new, 0) >= 7, 'the alerts first seen in the last days are counted by day')
    assert.equal(s.aging.critical.lt1d, 1)
    assert.equal(s.aging.low.gt30, 1)
    assert.equal(s.aging.medium.lt1d, 1)
    assert.equal(s.age_buckets.length, 5)
    for (const k of ['threat_intel', 'exposed_services', 'identity', 'exploitable', 'new_devices']) assert.equal(typeof s.concerns[k], 'number', k)
    assert.deepEqual(s.concerns, { threat_intel: 1, exposed_services: 0, identity: 0, exploitable: 1, new_devices: 1 })
    // superadmin without a tenant: all of them; the targets across organisations, strictest and loosest
    const all = await json(await w.call('GET', '/stats/summary', undefined, w.saHeaders))
    assert.equal(all.by_status.open, 5)
    assert.deepEqual([all.sla_policy.critical, all.sla_policy_max.critical], [10, 360])
    assert.deepEqual([all.sla_policy.high, all.sla_policy_max.high], [720, 720])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('stats/summary splits late fixes from late reviews, counts what no one owns, and marks late heatmap cells; the owner falls back to the advisory', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const p1 = await ev(w, { eventType: 'cti_match', severity: 'critical', details: { match_kind: 'ioc' }, firstSeen: ago(2 * DAY) })   // P1, 24 h: late
    const fixLate = await ev(w, { eventType: 'exposure', severity: 'critical', firstSeen: ago(20 * DAY) })                       // P3, 15 days: late
    const advised = await ev(w, { eventType: 'exposure', severity: 'critical', firstSeen: ago(20 * DAY) })                       // late, its advisory assigned
    await ev(w, { eventType: 'exposure', severity: 'critical', firstSeen: ago(10 * DAY), assignedTo: w.userId })               // P3 in time, assigned
    await ev(w, { eventType: 'new_device', severity: 'low', firstSeen: ago(9 * DAY) })                                          // P4, 7 days: a late review
    await w.t.db.insert(advisories).values({ eventId: advised, summary: 's', recommendedAction: 'r', status: 'open', assignedTo: w.userId } as never)
    const s = await json(await w.call('GET', '/stats/summary'))
    assert.deepEqual([s.sla_breaches, s.sla_breaches_fix, s.sla_breaches_review, s.sla_breaches_fix_unassigned], [4, 3, 1, 2])
    assert.deepEqual(s.by_tier, { 1: 1, 2: 0, 3: 3, 4: 1 })
    assert.deepEqual(s.by_tier_unassigned, { 1: 1, 2: 0, 3: 1, 4: 1 }, 'the advised one and the assigned one are owned')
    // critical opened 7-30 days ago: 3, of which the two 20-day-old ones are past their 15 days
    assert.deepEqual([s.aging.critical.d7_30, s.aging_overdue.critical.d7_30], [3, 2])
    assert.deepEqual([s.aging.critical.d1_3, s.aging_overdue.critical.d1_3], [1, 1], 'the P1 is past its 24 hours at 2 days')
    // the list: the advisory's assignee is the owner when the alert has none; the owner filters follow it
    const items = (await json(await w.call('GET', '?status=open&page_size=50'))).items
    const row = items.find((i: any) => i.event_id === advised)
    assert.deepEqual([row.assignee_name, row.advisory_assignee], [null, 'boss'])
    const unassigned = (await json(await w.call('GET', '?status=open&assigned_to=unassigned'))).items.map((i: any) => i.event_id)
    assert.ok(unassigned.includes(p1) && unassigned.includes(fixLate) && !unassigned.includes(advised))
    const mine = (await json(await w.call('GET', '?status=open&assigned_to=me'))).items.map((i: any) => i.event_id)
    assert.equal(mine.length, 2)
    assert.ok(mine.includes(advised))
    assert.equal((await json(await w.call('GET', '?status=open&overdue=true&tier_max=3'))).total, 3, 'the fixes-past-SLA list matches its count')
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('stats on an empty tenant: zeros, null MTTR, 100 percent resolution', async () => {
  const w = await world()
  try {
    const s = await json(await w.call('GET', '/stats/summary'))
    assert.deepEqual([s.total_alerts, s.avg_risk_score, s.mttr_hours, s.resolution_rate, s.sla_breaches], [0, 0, null, 100, 0])
  } finally { w.t.close() }
})

test('assignees lists active tenant members who can manage alerts', async () => {
  const w = await world()
  try {
    await seedUser(w.t.db, { tenantId: w.tenantId, role: 'tenant_user', username: 'zed', actions: ['alert.manage'] } as never)
    await seedUser(w.t.db, { tenantId: w.tenantId, role: 'tenant_user', username: 'gone', actions: ['alert.manage'], isActive: false } as never)
    await seedUser(w.t.db, { tenantId: w.tenantId, role: 'tenant_user', username: 'leaving', actions: ['alert.manage'], scheduledDeactivationAt: ago(HOUR) } as never)
    await seedUser(w.t.db, { tenantId: w.tenantId, role: 'tenant_user', username: 'later', actions: ['alert.manage'], scheduledDeactivationAt: new Date(Date.now() + DAY) } as never)
    const body = await json(await w.call('GET', '/assignees'))
    const names = body.items.map((i: any) => i.username ?? i.name)
    assert.ok(names.includes('boss') && names.includes('zed') && names.includes('later'), JSON.stringify(body))
    assert.equal(names.includes('gone'), false)
    assert.equal(names.includes('leaving'), false)
  } finally { w.t.close() }
})

test('GET /:eventId returns the triage context with typed fields, advisory, history, related assets and CTI', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const id = await ev(w, { eventType: 'cti_match', severity: 'high', details: { match_kind: 'ioc', indicator_value: 'evil.test' }, assignedTo: w.userId })
    await d.insert(advisories).values({ eventId: id, summary: 'sum', recommendedAction: 'act' })
    const peer = await seedAsset(d, { tenantId: w.tenantId, hostname: 'peer', ipAddress: '10.0.0.7' })
    await d.insert(assetRelationships).values({ sourceAssetId: w.assetId, targetAssetId: peer, relationshipType: 'connects_to' })
    const shared = await seedTenant(d)
    const tiId = crypto.randomUUID()
    await d.insert(tiEvents).values({ tiEventId: tiId, tenantId: shared, title: 'Shared event', status: 'published' })
    const ind = crypto.randomUUID()
    await d.insert(ctiIndicators).values({ indicatorId: ind, indicatorType: 'domain', value: 'evil.test', tiEventId: tiId, confidenceScore: '0.80' })
    await d.insert(eventCtiIndicators).values({ eventId: id, indicatorId: ind })
    await d.insert(auditLogs).values([
      { userId: w.userId, tenantId: w.tenantId, actionType: 'alert_update', targetEntity: id, previousState: { status: 'open' }, newState: { status: 'in_progress' }, timestamp: ago(2 * HOUR) },
      { userId: null, tenantId: w.tenantId, actionType: 'alert_auto', targetEntity: id, previousState: null, newState: { status: 'x' }, timestamp: ago(HOUR) },
    ])
    const res = await w.call('GET', `/${id}`)
    assert.equal(res.status, 200)
    const b = await json(res)
    assert.deepEqual([typeof b.priority_score, b.tier, typeof b.rank_score, typeof b.sla_hours, b.due_status], ['number', 1, 'number', 'number', 'on_track'])
    assert.match(b.due_at, ISO)
    assert.deepEqual(b.effort, { key: 'investigate', label: 'Investigate a possible compromise', hours: 4 })
    assert.equal(b.expected_resolve, null)
    assert.equal(b.reopened_at, null)
    assert.equal(b.reopen_count, 0)
    assert.equal(b.assignee_name, 'boss')
    assert.equal(b.asset.is_internet_facing, true)
    assert.equal(typeof b.asset.criticality_score, 'number')
    assert.equal(b.asset.internet_facing_confirmed, false)
    assert.equal(b.advisory.summary, 'sum')
    assert.deepEqual(b.related_assets.map((r: any) => [r.direction, r.hostname]), [['outbound', 'peer']])
    assert.deepEqual(b.cti_indicators.map((i: any) => [i.value, i.confidence, i.event_title, i.shared_by === null]), [['evil.test', 0.8, 'Shared event', false]])
    assert.deepEqual(b.history.map((h: any) => h.action), ['alert_auto', 'alert_update'], 'newest first')
    assert.equal(b.history[1].by, 'boss')
    assert.equal(b.history[0].by, null)
    assert.deepEqual(b.history[1].previous, { status: 'open' })
    assert.equal((await w.call('GET', `/${crypto.randomUUID()}`)).status, 404)
    assert.equal((await w.call('GET', '/not-a-uuid')).status, 404)
    assert.equal((await w.call('GET', `/${await seedEvent(d, { assetId: w.otherAsset })}`)).status, 404)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('resolved to open through the API returns reopened_at and reopen_count + 1', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const id = await ev(w)
    assert.equal((await w.call('PATCH', `/${id}`, { status: 'resolved' })).status, 400, 'closing needs a note')
    const closed = await w.call('PATCH', `/${id}`, { status: 'resolved', note: 'patched it' })
    assert.equal(closed.status, 200)
    let b = await json(await w.call('GET', `/${id}`))
    assert.deepEqual([b.status, b.reopened_at, b.reopen_count, b.resolution_note], ['resolved', null, 0, 'patched it'])
    assert.match(b.resolved_at, ISO)
    const reopened = await w.call('PATCH', `/${id}`, { status: 'open' })
    assert.equal(reopened.status, 200)
    b = await json(await w.call('GET', `/${id}`))
    assert.equal(b.status, 'open')
    assert.equal(b.reopen_count, 1)
    assert.match(b.reopened_at, ISO)
    assert.equal(b.resolved_at, null)
    const list = (await json(await w.call('GET', ''))).items.find((i: any) => i.event_id === id)
    assert.deepEqual([list.reopen_count, ISO.test(list.reopened_at)], [1, true])
    await w.call('PATCH', `/${id}`, { status: 'false_positive', note: 'not real' })
    await w.call('PATCH', `/${id}`, { status: 'in_progress' })
    b = await json(await w.call('GET', `/${id}`))
    assert.equal(b.reopen_count, 2)
    assert.equal(b.assigned_to, w.userId, 'starting work takes the alert')
    const actions = (await w.t.db.select().from(auditLogs).where(eq(auditLogs.targetEntity, id))).map((l) => l.actionType)
    assert.deepEqual(actions, ['alert_update', 'alert_update', 'alert_update', 'alert_update'])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('closing an alert resolves its advisory; assigning checks the assignee; acknowledge accepts a drift change into the baseline', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const id = await ev(w)
    await d.insert(advisories).values({ eventId: id, summary: 's', recommendedAction: 'r', status: 'in_progress' })
    assert.equal((await w.call('PATCH', `/${id}`, { status: 'accepted_risk', note: 'ok by me' })).status, 200)
    const adv = (await d.select().from(advisories))[0]!
    assert.equal(adv.status, 'resolved')
    assert.ok(adv.resolvedAt instanceof Date)
    assert.equal((await w.call('PATCH', `/${id}`, { assigned_to: crypto.randomUUID() })).status, 400)
    assert.equal((await w.call('PATCH', `/${id}`, { assigned_to: w.userId })).status, 200)
    assert.equal((await w.call('PATCH', `/${id}`, {})).status, 400)
    assert.equal((await w.call('PATCH', `/${crypto.randomUUID()}`, { note: 'x' })).status, 404)

    // drift: a port opened; acknowledging moves the baseline for that port only
    const baseline = buildBaseline({ ports: [22], osInfo: { ports: [22, 8080] }, hostname: 'web-01', isInternetFacing: true, deviceType: 'server' })
    await d.update(assets).set({ baselineState: baseline, osInfo: { ports: [22, 8080] } }).where(eq(assets.assetId, w.assetId))
    const drift = await ev(w, { eventType: 'port_opened', severity: 'low', details: { port: 8080 } })
    const res = await w.call('POST', `/${drift}/acknowledge`)
    assert.equal(res.status, 200)
    assert.equal((await d.select().from(events).where(eq(events.eventId, drift)))[0]!.status, 'accepted_risk')
    const after = (await d.select().from(assets).where(eq(assets.assetId, w.assetId)))[0]!
    assert.deepEqual((after.baselineState as any).ports, [22, 8080])
    assert.equal((after.baselineState as any).auto_set, false)
    assert.equal((await d.select().from(assetDrift)).length, 1)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('bulk update: 150 alerts, one audit row each, advisories resolved, tenant scope, statements counted', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const ids: string[] = []
    for (let i = 0; i < 150; i++) ids.push(await ev(w, { details: { n: i } }))
    const foreign = await seedEvent(d, { assetId: w.otherAsset })
    await d.insert(advisories).values(ids.slice(0, 5).map((eventId) => ({ eventId, summary: 's', recommendedAction: 'r' })))
    w.t.stats.statements = 0
    const res = await w.call('POST', '/bulk', { event_ids: [...ids, foreign], status: 'resolved', note: 'bulk fixed' })
    assert.equal(res.status, 200)
    assert.deepEqual(await json(res), { updated: 150, skipped: 1 })
    assert.ok(w.t.stats.statements < 60, `${w.t.stats.statements} statements`)
    const rows = await d.select().from(events).where(eq(events.status, 'resolved'))
    assert.equal(rows.length, 150)
    assert.equal(rows.every((r) => r.resolutionNote === 'bulk fixed' && r.resolvedBy === w.userId && r.resolvedAt instanceof Date), true)
    assert.equal((await d.select().from(events).where(eq(events.eventId, foreign)))[0]!.status, 'open')
    const logs = await d.select().from(auditLogs).where(eq(auditLogs.actionType, 'alert_update'))
    assert.equal(logs.length, 150)
    assert.deepEqual(logs[0]!.newState, { status: 'resolved', assigned_to: null, note: 'bulk fixed' })
    assert.equal((await d.select().from(advisories)).every((a) => a.status === 'resolved'), true)
    // starting work in bulk: an unowned alert goes to the caller, an owned one stays
    const fresh = await ev(w)
    const owned = await ev(w, { assignedTo: w.userId })
    assert.equal((await w.call('POST', '/bulk', { event_ids: [fresh, owned], status: 'in_progress' })).status, 200)
    assert.equal((await d.select().from(events).where(eq(events.eventId, fresh)))[0]!.assignedTo, w.userId)
    assert.equal((await w.call('POST', '/bulk', { event_ids: [fresh], status: 'resolved' })).status, 400)
    assert.equal((await w.call('POST', '/bulk', { event_ids: [], status: 'open' })).status, 400)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

// The brief's name was "cvss >= 7 filter includes 10.0", but this area has no SQL cvss threshold: the only SQL use of cvss is the sort key
// (descPg(cveFindings.cvss)), so that is what is proven, with two findings tied on kev and epss so the cvss key decides.
test('CVE findings sort by cvss as a number (10.0 above 9.8 on equal kev and epss), after KEV and EPSS; search and fixed filters', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const id = await ev(w, { eventType: 'cve_detected', details: { shape: 'package', package_name: 'x' } })
    const f = (cveId: string, over: Record<string, unknown>) => d.insert(cveFindings).values({ eventId: id, assetId: w.assetId, cveId, packageName: 'x', severity: 'high', ...over } as never)
    await f('CVE-A', { cvss: '10.0', epss: '0.10000' })
    await f('CVE-B', { cvss: '9.8', epss: null })
    await f('CVE-C', { cvss: '6.9', epss: '0.90000', kev: true })
    await f('CVE-D', { cvss: '7.0', epss: '0.50000' })
    await f('CVE-E', { cvss: '8.8', epss: '0.50000', fixedAt: ago(DAY) })
    await f('CVE-F', { cvss: '10.0', epss: '0.30000' })   // same kev and epss as CVE-G: only cvss orders them
    await f('CVE-G', { cvss: '9.8', epss: '0.30000' })
    const body = await json(await w.call('GET', `/${id}/cves`))
    assert.deepEqual(body.items.map((i: any) => i.cve_id), ['CVE-C', 'CVE-D', 'CVE-F', 'CVE-G', 'CVE-A', 'CVE-B'])
    assert.deepEqual(body.items.map((i: any) => i.cvss), [6.9, 7, 10, 9.8, 10, 9.8])
    assert.ok(body.items.every((i: any) => typeof i.cvss === 'number'))
    assert.equal(body.total, 6)
    assert.deepEqual(body.items.map((i: any) => i.epss), [0.9, 0.5, 0.3, 0.3, 0.1, null])
    assert.equal(body.items[0].kev, true)
    assert.deepEqual(body.items.filter((i: any) => i.cvss >= 7).map((i: any) => i.cve_id), ['CVE-D', 'CVE-F', 'CVE-G', 'CVE-A', 'CVE-B'], '10.0 is >= 7 as a number')
    assert.deepEqual((await json(await w.call('GET', `/${id}/cves?q=cve-b`))).items.map((i: any) => i.cve_id), ['CVE-B'])
    assert.deepEqual((await json(await w.call('GET', `/${id}/cves?fixed=true`))).items.map((i: any) => i.cve_id), ['CVE-E'])
    assert.equal((await w.call('GET', `/${await ev(w)}/cves`)).status, 400)
  } finally { w.t.close() }
})

test('windows-cves answers 400 for other alert types and lists what is unavailable for a Windows patch alert; advisory generation is queued', async () => {
  const w = await world()
  try {
    assert.equal((await w.call('GET', `/${await ev(w)}/windows-cves`)).status, 400)
    const patch = await ev(w, { eventType: 'os_patch_missing', details: { product: 'Windows 11', missing: [{ month: '2026-Nov', fixed_build: '1', kb: 'KB1' }] } })
    const body = await json(await w.call('GET', `/${patch}/windows-cves`))
    assert.deepEqual([body.product, body.cves, body.unavailable], ['Windows 11', [], ['2026-Nov']])
    const q = await w.call('POST', `/${patch}/advisory`)
    assert.deepEqual(await json(q), { message: 'Advisory generation queued', task_queued: true })
    assert.deepEqual(w.env.ADVISORY_QUEUE.sent.filter((m: any) => m.type === 'advisory'), [{ type: 'advisory', eventId: patch, userId: w.userId }])
  } finally { w.t.close() }
})

test('a vulnerable service with an exploited CVE is an exploitable risky service, not a threat-intel compromise', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    // has_cti_match on a service means kev > 0 (lib/serviceIdentity.ts): an exploited flaw somewhere, nothing seen here
    const kev = await ev(w, { eventType: 'vulnerable_service', severity: 'critical', details: { port: 161, max_cvss: 10, kev: true, kev_count: 1, has_cti_match: true } })
    const plain = await ev(w, { eventType: 'vulnerable_service', severity: 'high', details: { port: 22, max_cvss: 7.5, kev: false, kev_count: 0, has_cti_match: false } })
    const ioc = await ev(w, { eventType: 'cti_match', severity: 'high', details: { match_kind: 'ioc' } })
    const ids = async (q: string) => (await json(await w.call('GET', q))).items.map((i: any) => i.event_id as string).sort()
    assert.deepEqual(await ids('?concern=threat_intel'), [ioc])
    assert.deepEqual(await ids('?concern=exploitable'), [kev])
    assert.deepEqual(await ids('?concern=exposed_services'), [kev, plain].sort())
    const s = await json(await w.call('GET', '/stats/summary'))
    assert.deepEqual([s.concerns.threat_intel, s.concerns.exploitable, s.concerns.exposed_services], [1, 1, 2])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('Likely-exploited CVEs: exploited in the wild or likely to be, not what an advisory or a feed only names', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const inside = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'pc-01', isInternetFacing: false })
    const at = (over: Record<string, unknown>) => ev(w, { assetId: inside, ...over })
    const want = [
      await at({ eventType: 'cve_detected', severity: 'high', details: { shape: 'package', kev_count: 2, has_cti_match: true } }),   // KEV / MyCERT exploited
      await at({ eventType: 'cve_detected', severity: 'medium', details: { shape: 'package', max_epss: 0.4 } }),                    // EPSS >= 10%
      await ev(w, { eventType: 'cve_detected', severity: 'critical', details: { shape: 'package' } }),                             // critical, internet-facing
      await at({ eventType: 'cve_detected', severity: 'high', details: { kev: true, ai_triage: { exploitability: 'unlikely_on_this_host' } } }), // exploited beats an AI "unlikely"
      await at({ eventType: 'os_patch_missing', severity: 'high', details: { exploited: 1 } }),
      await at({ eventType: 'cti_match', severity: 'high', details: { rule: 'R12', match_kind: 'watchlist', exploited: true } }),  // advisory says exploited
    ]
    // named only: a MyCERT advisory lists the CVE (has_cti_match) or names the program, watched software, an AI "unlikely" EPSS
    await at({ eventType: 'cve_detected', severity: 'high', details: { shape: 'package', has_cti_match: true, kev: false, kev_count: 0 } })
    await at({ eventType: 'cti_match', severity: 'medium', details: { rule: 'R12', match_kind: 'watchlist', exploited: false } })
    await at({ eventType: 'cti_match', severity: 'medium', details: { match_kind: 'watchlist' } })
    await at({ eventType: 'cve_detected', severity: 'high', details: { max_epss: 0.9, ai_triage: { exploitability: 'unlikely_on_this_host' } } })
    await at({ eventType: 'cve_detected', severity: 'critical', details: { shape: 'package' } })                                   // critical, not exposed
    const got = (await json(await w.call('GET', '?concern=exploitable&page_size=200'))).items.map((i: any) => i.event_id as string).sort()
    assert.deepEqual(got, [...want].sort())
    assert.equal((await json(await w.call('GET', '/stats/summary'))).concerns.exploitable, want.length)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})
