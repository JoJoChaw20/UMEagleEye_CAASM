// The response SLA (events.acknowledged_at, lib/priority.ts ack*) and GET /events/sla-performance
// (services/slaPerformance.ts) on D1. Expected values are counted by hand from the seed.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq, sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { auditLogs, events, tenants } from '../db/schema.d1'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const ago = (ms: number) => new Date(Date.now() - ms)
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as any

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'web-01', ipAddress: '10.0.0.5', deviceType: 'server', isInternetFacing: false })
  const otherAsset = await seedAsset(t.db, { tenantId: other, hostname: 'other-01' })
  const call = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/events${path}`, { headers, body })
  const tenantCall = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/tenants/${tenantId}${path}`, { headers, body })
  return { t, env, tenantId, other, userId, assetId, otherAsset, call, tenantCall }
}
type W = Awaited<ReturnType<typeof world>>
// tier 3 (P3) unless said otherwise; first seen `age` ago
const ev = (w: W, age: number, over: Record<string, unknown> = {}) =>
  seedEvent(w.t.db, { assetId: w.assetId, eventType: 'exposure', severity: 'medium', details: {}, firstSeen: ago(age), ...over } as never)
const ackOf = async (w: W, id: string) => (await w.t.db.select({ a: events.acknowledgedAt }).from(events).where(eq(events.eventId, id)))[0]!.a

test('the response clock: a person\'s first change acknowledges; a reopen needs a new response; P1 is due within the hour', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const id = await ev(w, 2 * HOUR)
    let item = (await json(await w.call('GET', ''))).items.find((i: any) => i.event_id === id)
    assert.equal(item.priority, 'P3')
    assert.equal(item.ack_status, 'on_track', 'P3: 24 hours to respond, 2 used')
    assert.match(item.ack_due_at, ISO)
    assert.equal(item.acknowledged_at, null)

    assert.equal((await w.call('PATCH', `/${id}`, { assigned_to: w.userId })).status, 200)
    const first = await ackOf(w, id)
    assert.ok(first instanceof Date)
    // a second change keeps the first response time
    assert.equal((await w.call('PATCH', `/${id}`, { status: 'in_progress' })).status, 200)
    assert.equal((await ackOf(w, id))!.getTime(), first!.getTime())
    item = (await json(await w.call('GET', ''))).items.find((i: any) => i.event_id === id)
    assert.equal(item.ack_status, 'acknowledged')
    assert.match(item.acknowledged_at, ISO)

    // closed, then reopened by a scan: the old response does not count for the new clock
    await w.call('PATCH', `/${id}`, { status: 'resolved', note: 'fixed' })
    await w.t.db.update(events).set({ acknowledgedAt: ago(DAY) }).where(eq(events.eventId, id))
    await w.t.db.update(events).set({ status: 'open' }).where(eq(events.eventId, id))     // the events_reopen trigger stamps reopened_at
    const detail = await json(await w.call('GET', `/${id}`))
    assert.equal(detail.reopen_count, 1)
    assert.equal(detail.acknowledged_at, null)
    assert.equal(detail.ack_status, 'on_track')

    // P1 (a high threat-intel match on the device), 2 hours old and nobody responded: response SLA breached
    const p1 = await ev(w, 2 * HOUR, { eventType: 'cti_match', severity: 'high', details: { match_kind: 'ioc' } })
    const p1d = await json(await w.call('GET', `/${p1}`))
    assert.deepEqual([p1d.priority, p1d.ack_status], ['P1', 'overdue'])
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('bulk changes acknowledge only alerts not yet acknowledged since their clock started', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const fresh = await ev(w, HOUR)
    const done = await ev(w, 3 * HOUR, { acknowledgedAt: ago(2 * HOUR) })
    const stale = await ev(w, 3 * HOUR, { reopenedAt: ago(HOUR), acknowledgedAt: ago(2 * HOUR) })   // acknowledged before the reopen
    const res = await w.call('POST', '/bulk', { event_ids: [fresh, done, stale], assigned_to: w.userId })
    assert.equal(res.status, 200)
    const near = (d: Date | null) => d != null && Math.abs(d.getTime() - Date.now()) < 60_000
    assert.ok(near(await ackOf(w, fresh)), 'fresh: now')
    assert.ok(Math.abs((await ackOf(w, done))!.getTime() - ago(2 * HOUR).getTime()) < 60_000, 'done: kept')
    assert.ok(near(await ackOf(w, stale)), 'stale: a new response for the new clock')
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('SLA performance: per priority counts, compliance, MTTR / MTTA, lists, tenant scope', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    // P3 medium: resolution target 90 days, response 24 hours
    // resolved within SLA, responded in 2 h
    await ev(w, 10 * DAY, { status: 'resolved', resolvedAt: ago(5 * DAY), acknowledgedAt: ago(10 * DAY - 2 * HOUR) })
    // resolved within SLA, responded late (30 h)
    await ev(w, 20 * DAY, { status: 'resolved', resolvedAt: ago(DAY), acknowledgedAt: ago(20 * DAY - 30 * HOUR) })
    // open, no response for 3 days: response breached, resolution on track
    const silent = await ev(w, 3 * DAY)
    // open, resolution breached (first seen 100 days ago, outside the response period)
    const late = await ev(w, 100 * DAY, { acknowledgedAt: ago(99 * DAY) })
    // closed automatically before anyone responded: left out of the response SLA
    await ev(w, 2 * DAY, { status: 'resolved', resolvedAt: ago(DAY) })
    // a false positive is a decision, not a fix: left out of the resolution SLA
    // (responded in 12 h: that counts for the response SLA)
    await ev(w, 5 * DAY, { status: 'false_positive', resolvedAt: ago(4 * DAY), acknowledgedAt: ago(4.5 * DAY) })
    // P4 review (new device, 7 days to resolve), 6.5 days old: at risk within 24 h
    const soon = await ev(w, 6.5 * DAY, { eventType: 'new_device', severity: 'low', acknowledgedAt: ago(6 * DAY) })
    // another tenant's alert never counts
    await seedEvent(d, { assetId: w.otherAsset, eventType: 'exposure', severity: 'medium', details: {}, firstSeen: ago(3 * DAY) } as never)

    const res = await w.call('GET', '/sla-performance?days=30')
    assert.equal(res.status, 200)
    const b = await json(res)
    assert.equal(b.days, 30)
    const p3 = b.by_priority.find((r: any) => r.priority === 'P3')
    assert.deepEqual([p3.open, p3.breached, p3.awaiting_response, p3.response_breached], [2, 1, 1, 1])
    // resolution: 3 resolved (the automatic close counts: it was fixed), all within 90 days
    assert.deepEqual([p3.resolved, p3.resolved_within, p3.resolution_pct], [3, 3, 100])
    // response: 3 acknowledged in the period (2 h, 30 h, the false positive at 12 h) + 1 open past its target = 4; 2 within
    assert.deepEqual([p3.responded, p3.responded_within, p3.response_pct], [4, 2, 50])
    assert.equal(p3.mtta_hours, 12, 'median of 2, 12 and 30 hours')
    const p4 = b.by_priority.find((r: any) => r.priority === 'P4')
    assert.deepEqual([p4.open, p4.at_risk], [1, 1])
    const list = async (kind: string, q = '') => json(await w.call('GET', `/sla-performance/list?kind=${kind}${q}`))
    assert.deepEqual((await list('breached')).items.map((a: any) => a.event_id), [late])
    assert.deepEqual((await list('at_risk')).items.map((a: any) => a.event_id), [soon])
    const nr = await list('no_response')
    assert.deepEqual([nr.total, nr.page, nr.page_size, nr.items.map((a: any) => a.event_id)], [1, 1, 25, [silent]])
    assert.equal((await w.call('GET', '/sla-performance/list?kind=nope')).status, 400)
    assert.equal(b.weekly.length, 12)
    assert.equal(b.weekly.reduce((s: number, x: any) => s + x.resolved, 0), 3)
    assert.equal(b.totals.open, 3)
    assert.equal((await json(await w.call('GET', '/sla-performance?days=7'))).days, 30, 'only 30 or 90')
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('SLA performance for any window: the last 30 days equal the page\'s 30; a closed window counts only its own fixes', async () => {
  const w = await world()
  try {
    await ev(w, 10 * DAY, { status: 'resolved', resolvedAt: ago(5 * DAY), acknowledgedAt: ago(10 * DAY - 2 * HOUR) })
    await ev(w, 50 * DAY, { status: 'resolved', resolvedAt: ago(40 * DAY), acknowledgedAt: ago(49 * DAY) })
    await ev(w, 3 * DAY)
    const { slaPerformance, slaPerformanceBetween } = await import('../services/slaPerformance')
    const page = await slaPerformance(w.t.db, w.tenantId, 30)
    const { days, ...same } = page
    assert.equal(days, 30)
    const between = await slaPerformanceBetween(w.t.db, w.tenantId, ago(30 * DAY).toISOString())
    assert.deepEqual(between.by_priority, same.by_priority)
    assert.deepEqual(between.totals, same.totals)
    // 60 to 20 days ago: only the fix made 40 days ago
    const closed = await slaPerformanceBetween(w.t.db, w.tenantId, ago(60 * DAY).toISOString(), ago(20 * DAY).toISOString())
    assert.equal(closed.by_priority.find((r) => r.priority === 'P3')!.resolved, 1)
    assert.equal(closed.totals.resolved, 1)
  } finally { w.t.close() }
})

test('SLA lists are paged: every breached alert reachable, oldest due first, pages do not overlap', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    // 60 P4 new devices past their 7-day resolution SLA, first seen 8 to 67 days ago
    const ids: string[] = []
    for (let i = 0; i < 60; i++) ids.push(await ev(w, (8 + i) * DAY, { eventType: 'new_device', severity: 'low', acknowledgedAt: ago((8 + i) * DAY - HOUR) }))
    const page = async (p: number) => json(await w.call('GET', `/sla-performance/list?kind=breached&page=${p}&page_size=25`))
    const [p1, p2, p3] = [await page(1), await page(2), await page(3)]
    assert.deepEqual([p1.total, p1.items.length, p2.items.length, p3.items.length], [60, 25, 25, 10])
    const seen = [...p1.items, ...p2.items, ...p3.items].map((a: any) => a.event_id)
    assert.equal(new Set(seen).size, 60)
    assert.deepEqual(seen, [...ids].reverse(), 'the oldest due first')
    assert.equal((await json(await w.call('GET', '/sla-performance/list?kind=breached&page_size=500'))).page_size, 100)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('SLA policy: response targets are editable like the others, the policy says who changed it last', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    let b = await json(await w.tenantCall('GET', '/sla-policy'))
    assert.deepEqual([b.effective.ack_p1, b.effective.ack_p4, b.last_changed], [1, 72, null])
    const put = await w.tenantCall('PUT', '/sla-policy', { targets: { ack_p1: 2, nope: 5 } })
    assert.equal(put.status, 400)
    assert.match((await json(put)).detail, /nope: not an SLA target/)
    assert.equal((await w.tenantCall('PUT', '/sla-policy', { targets: { ack_p1: 2 } })).status, 200)
    b = await json(await w.tenantCall('GET', '/sla-policy'))
    assert.equal(b.effective.ack_p1, 2)
    assert.equal(b.last_changed.by, 'boss')
    assert.match(new Date(b.last_changed.at).toISOString(), ISO)
    // the queue reads the tenant's own response target
    const [t] = await w.t.db.select({ p: tenants.slaPolicy }).from(tenants).where(eq(tenants.tenantId, w.tenantId))
    assert.deepEqual(t!.p, { ack_p1: 2 })
    const p1 = await ev(w, 100 * 60_000, { eventType: 'cti_match', severity: 'critical', details: { match_kind: 'ioc' } })
    assert.equal((await json(await w.call('GET', `/${p1}`))).ack_status, 'due_soon', '100 minutes of 2 hours: the last quarter')
    assert.equal((await w.t.db.select({ n: sql<number>`count(*)` }).from(auditLogs).where(eq(auditLogs.actionType, 'tenant.sla_policy')))[0]!.n, 1)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})
