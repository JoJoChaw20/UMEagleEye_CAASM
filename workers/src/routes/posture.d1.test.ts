// routes/posture.ts and services/posture.ts on D1. Postgres original (364f9c0): count(*)::int, inArray, db.execute in weekly.
// Expected values are counted by hand from the seed.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { postureMetrics, weeklySnapshots } from '../db/schema.d1'
import { computePosture, savePostureSnapshot } from '../services/posture'
import { wasOpenAt } from '../lib/eventStatus'
import { events } from '../db/schema.d1'
import { and, eq } from 'drizzle-orm'
import { weekStartOf } from '../lib/weekly'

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
  const admin = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId: admin, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const a1 = await seedAsset(t.db, { tenantId, hostname: 'big-1', ipAddress: '10.0.0.1', criticalityScore: 9, createdAt: ago(20 * DAY) } as never)
  const a2 = await seedAsset(t.db, { tenantId, hostname: 'big-2', criticalityScore: 8, createdAt: ago(20 * DAY) } as never)
  const a3 = await seedAsset(t.db, { tenantId, hostname: 'small', criticalityScore: 5, createdAt: ago(20 * DAY) } as never)
  await seedAsset(t.db, { tenantId, hostname: 'gone', criticalityScore: 10, lifecycle: 'retired', createdAt: ago(20 * DAY) } as never)   // out of service
  const b1 = await seedAsset(t.db, { tenantId: other, hostname: 'other', criticalityScore: 9 })
  const call = (method: string, path: string, h = headers) => callApi(env, method, `/api/v1/posture${path}`, { headers: h })
  return { t, env, tenantId, other, headers, saHeaders, a1, a2, a3, b1, call }
}
type W = Awaited<ReturnType<typeof world>>
const seedAlerts = async (w: W) => {
  const ev = (assetId: string, severity: string, over: Record<string, unknown> = {}) =>
    seedEvent(w.t.db, { assetId, eventType: 'exposure', severity, details: {}, ...over } as never)
  const c1 = await ev(w.a1, 'critical', { lastSeen: ago(3 * HOUR) })
  const c2 = await ev(w.a2, 'critical', { status: 'in_progress', lastSeen: ago(HOUR) })
  await ev(w.a3, 'critical', { status: 'resolved', resolvedAt: ago(HOUR) })           // closed: not counted
  await ev(w.a1, 'high'); await ev(w.a1, 'high'); await ev(w.a3, 'high')
  await ev(w.a3, 'medium')
  await ev(w.b1, 'critical')                                                          // another tenant
  return { c1, c2 }
}

test('GET /posture/current counts open critical and high alerts of the tenant, as numbers, with the drivers', async () => {
  const w = await world()
  try {
    const { c1, c2 } = await seedAlerts(w)
    const res = await w.call('GET', '/current')
    assert.equal(res.status, 200)
    const b = await json(res)
    // 100 - 2 x 5 - 3 x 2 - 10 (2 of 3 assets are critical assets, over the 20% limit)
    assert.equal(b.overall_score, 74)
    assert.deepEqual([b.total_assets, b.total_critical_assets, b.open_critical_events, b.open_high_events], [3, 2, 2, 3])
    for (const k of ['overall_score', 'total_assets', 'total_critical_assets', 'open_critical_events', 'open_high_events']) assert.equal(typeof b[k], 'number', k)
    assert.deepEqual(b.score_drivers, [
      { key: 'critical_alerts', label: '2 open critical alerts', count: 2, per: 5, max: 40, impact: -10, top_types: [{ event_type: 'exposure', count: 2 }] },
      { key: 'high_alerts', label: '3 open high alerts', count: 3, per: 2, max: 20, impact: -6, top_types: [{ event_type: 'exposure', count: 3 }] },
      { key: 'critical_assets', label: '67% of assets are of critical importance (limit 20%)', count: 2, percent: 67, limit_percent: 20, max: 10, impact: -10 },
    ])
    // the drivers explain the score exactly
    assert.equal(100 + b.score_drivers.reduce((s: number, d: any) => s + d.impact, 0), b.overall_score)
    assert.deepEqual(b.top_risks.map((r: any) => r.event_id), [c2, c1], 'newest first')
    assert.deepEqual(Object.keys(b.top_risks[0]).sort(), ['asset_id', 'event_id', 'event_type', 'severity'])
    // the superadmin picks a tenant, or sees all
    assert.equal((await json(await w.call('GET', `/current?tenant_id=${w.other}`, w.saHeaders))).open_critical_events, 1)
    assert.equal((await json(await w.call('GET', '/current', w.saHeaders))).open_critical_events, 3)
    // a tenant with no asset: score 100, no top risks
    const empty = await seedTenant(w.t.db)
    const emptyUser = await seedUser(w.t.db, { tenantId: empty, role: 'tenant_superadmin', username: 'e' })
    const e = await json(await w.call('GET', '/current', await authHeaders(w.env, { userId: emptyUser, role: 'tenant_superadmin', tenantId: empty, username: 'e' })))
    assert.deepEqual([e.overall_score, e.total_assets, e.top_risks], [100, 0, []])
    assert.deepEqual(e.score_drivers.map((d: any) => [d.key, d.impact]), [['critical_alerts', 0], ['high_alerts', 0], ['critical_assets', 0]])
  } finally { w.t.close() }
})

test('GET /posture/history rebuilds each day from the alerts open at its end', async () => {
  const w = await world()
  try {
    await seedEvent(w.t.db, { assetId: w.a1, eventType: 'exposure', severity: 'critical', firstSeen: ago(10 * DAY) } as never)
    await seedEvent(w.t.db, { assetId: w.a1, eventType: 'exposure', severity: 'critical', firstSeen: ago(10 * DAY), status: 'resolved', resolvedAt: ago(5 * DAY) } as never)
    await seedEvent(w.t.db, { assetId: w.a2, eventType: 'exposure', severity: 'high', firstSeen: ago(10 * DAY), status: 'false_positive', resolvedAt: ago(DAY) } as never)   // never counted
    await seedEvent(w.t.db, { assetId: w.a2, eventType: 'exposure', severity: 'high', firstSeen: ago(1) } as never)
    await seedEvent(w.t.db, { assetId: w.a2, eventType: 'exposure', severity: 'critical', firstSeen: ago(10 * DAY), resolvedAt: ago(20 * DAY), status: 'resolved' } as never)   // resolved before the window: not read
    const res = await w.call('GET', '/history?limit=7')
    assert.equal(res.status, 200)
    const { items } = await json(res)
    assert.equal(items.length, 7)
    assert.deepEqual(items.map((i: any) => i.open_critical_events), [2, 1, 1, 1, 1, 1, 1], 'the fixed one is open until 5 days ago')
    assert.deepEqual(items.map((i: any) => i.open_high_events), [0, 0, 0, 0, 0, 0, 1])
    for (const i of items) {
      assert.equal(i.snapshot_id, '00000000-0000-0000-0000-000000000000')
      assert.match(i.timestamp, ISO)
      assert.equal(typeof i.overall_score, 'number')
      assert.equal(i.total_assets, 3)
    }
    assert.equal((await json(await w.call('GET', '/history'))).items.length, 14, 'default 14 days')
    assert.equal((await json(await w.call('GET', '/history?days=500'))).items.length, 365, 'at most a year')
  } finally { w.t.close() }
})

test('GET /posture/weekly: recorded weeks newest first with ISO week names, this week so far, and the comparison', async () => {
  const w = await world()
  try {
    const metrics = (open: number) => ({ assets_total: 10, assets_added: 1, assets_removed: 0, open_end: open, open_by_tier: { 1: 0, 2: 0, 3: open, 4: 0 },
      open_by_severity: { critical: 0, high: open, medium: 0, low: 0 }, open_by_type: {}, overdue_end: 0, new: 2, resolved: 1, closed_other: 0,
      median_resolve_hours: 5, on_time: 1, on_time_pct: 100, kev_open_end: 0, sightings_new: 0, posture_score: 80 })
    await w.t.db.insert(weeklySnapshots).values([
      { tenantId: w.tenantId, weekStart: '2026-11-02', metrics: metrics(9), backfilled: true },
      { tenantId: w.tenantId, weekStart: '2026-11-09', metrics: metrics(7), backfilled: false },
      { tenantId: w.tenantId, weekStart: '2026-11-16', metrics: metrics(4), backfilled: false },
      { tenantId: w.other, weekStart: '2026-11-16', metrics: metrics(1), backfilled: false },
    ] as never)
    const res = await w.call('GET', '/weekly?weeks=2')
    assert.equal(res.status, 200)
    const b = await json(res)
    assert.deepEqual(b.weeks.map((x: any) => [x.week_start, x.iso_week, x.backfilled]), [['2026-11-16', '2026-W47', false], ['2026-11-09', '2026-W46', false]])
    assert.equal(b.weeks[0].metrics.open_end, 4)
    assert.equal(b.current.week_start, weekStartOf(new Date()))
    assert.match(b.current.iso_week, /^\d{4}-W\d{2}$/)
    assert.equal(typeof b.current.metrics.open_end, 'number')
    const open = b.vs_last_week.find((x: any) => x.key === 'open_end')
    assert.ok(open, 'the open alerts row is compared')
    // the superadmin must name a tenant
    assert.equal((await w.call('GET', '/weekly', w.saHeaders)).status, 400)
    assert.equal((await json(await w.call('GET', `/weekly?tenant_id=${w.other}&weeks=1`, w.saHeaders))).weeks[0].metrics.open_end, 1)
  } finally { w.t.close() }
})

test('the scheduled posture job writes one posture_metrics row with an ISO timestamp', async () => {
  const w = await world()
  try {
    await seedAlerts(w)
    await savePostureSnapshot(w.t.db, w.tenantId)
    const rows = await w.t.db.select().from(postureMetrics)
    assert.equal(rows.length, 1)
    const r = rows[0]!
    assert.equal(r.tenantId, w.tenantId)
    assert.deepEqual([r.overallScore, r.totalAssets, r.totalCriticalAssets, r.openCriticalEvents], [74, 3, 2, 2])
    const raw = w.t.raw.prepare('SELECT timestamp, top_risks FROM posture_metrics').get() as { timestamp: string; top_risks: string }
    assert.match(raw.timestamp, ISO)
    assert.ok(Math.abs(Date.parse(raw.timestamp) - Date.now()) < 5000)
    assert.deepEqual(JSON.parse(raw.top_risks), [
      { asset_id: w.a1, ip: '10.0.0.1', hostname: 'big-1', risk: 'High criticality asset' },
      { asset_id: w.a2, ip: null, hostname: 'big-2', risk: 'High criticality asset' },
    ])
    assert.ok(r.timestamp instanceof Date)
    // the platform-wide snapshot has no tenant, and counts every tenant
    await savePostureSnapshot(w.t.db)
    const platform = (await w.t.db.select().from(postureMetrics)).find((x) => x.tenantId === null)!
    assert.deepEqual([platform.totalAssets, platform.openCriticalEvents], [4, 3])
    const c = await computePosture(w.t.db, w.tenantId)
    assert.equal(typeof c.openCriticalEvents, 'number')
    assert.equal(c.topRisks.length, 2)
  } finally { w.t.close() }
})

test('wasOpenAt: an alert was open at an instant if raised by then and not closed before it; false positives never', async () => {
  const w = await world()
  try {
    const at = new Date('2026-11-10T12:00:00.000Z')
    const mk = (over: Record<string, unknown>) => seedEvent(w.t.db, { assetId: w.a1, eventType: 'exposure', severity: 'low', ...over } as never)
    const raisedAtInstant = await mk({ firstSeen: at })                                               // first_seen <= at: open
    await mk({ firstSeen: new Date(at.getTime() + 1) })
    await mk({ firstSeen: new Date(at.getTime() - DAY), status: 'resolved', resolvedAt: at })   // resolved_at > at fails: closed
    const closedAfter = await mk({ firstSeen: new Date(at.getTime() - DAY), status: 'resolved', resolvedAt: new Date(at.getTime() + 1) })
    const stillOpen = await mk({ firstSeen: new Date(at.getTime() - DAY) })
    await mk({ firstSeen: new Date(at.getTime() - DAY), status: 'false_positive', resolvedAt: new Date(at.getTime() + DAY) })
    const rows = await w.t.db.select({ id: events.eventId }).from(events).where(and(eq(events.assetId, w.a1), wasOpenAt(at)))
    assert.deepEqual(rows.map((r) => r.id).sort(), [raisedAtInstant, closedAfter, stillOpen].sort())
  } finally { w.t.close() }
})
