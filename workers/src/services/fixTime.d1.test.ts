// services/fixTime.ts on D1. The Postgres original (1d84635) took the median with percentile_cont(0.5) within group (order by ...);
// D1 has no ordered-set aggregate, so the hours are read and the median is computed in TypeScript (linear interpolation, as Postgres).
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { eq } from 'drizzle-orm'
import { assets } from '../db/schema.d1'
import { MIN_RESOLVED, expectedTimeToResolve, fixTimeSummary, percentileCont, timeToResolveRows } from './fixTime'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const ago = (ms: number) => new Date(Date.now() - ms)

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'a', criticalityScore: 5 })
  const otherAsset = await seedAsset(t.db, { tenantId: other, hostname: 'o' })
  return { t, tenantId, other, assetId, otherAsset }
}
/** A resolved alert that took `hours` and was resolved `resolvedAgo` ms ago. */
const resolved = (t: ReturnType<typeof testDb>, assetId: string, type: string, hours: number, resolvedAgo: number, over: Record<string, unknown> = {}) =>
  seedEvent(t.db, { assetId, eventType: type, severity: 'low', status: 'resolved', firstSeen: ago(resolvedAgo + hours * HOUR), resolvedAt: ago(resolvedAgo), ...over } as never)

test('percentileCont is linear interpolation like Postgres (even, odd, one value, none)', () => {
  assert.equal(percentileCont([1, 2, 3, 10], 0.5), 2.5)
  assert.equal(percentileCont([1, 5, 9], 0.5), 5)
  assert.equal(percentileCont([7], 0.5), 7)
  assert.equal(percentileCont([], 0.5), null)
  assert.equal(percentileCont([0, 10], 0.25), 2.5)
})

test('fix-time median equals percentile_cont(0.5) for an even and an odd count', async () => {
  const { t, tenantId, assetId, otherAsset } = await world()
  try {
    for (const h of [1, 2, 3, 10]) await resolved(t, assetId, 'port_opened', h, DAY)          // even: (2 + 3) / 2
    for (const h of [1, 5, 9]) await resolved(t, assetId, 'new_device', h, DAY)              // odd: the middle
    for (let h = 1; h <= 150; h++) await resolved(t, assetId, 'exposure', h, 2 * DAY)         // 150 values: (75 + 76) / 2
    await resolved(t, otherAsset, 'port_opened', 500, DAY)                                   // another tenant: not counted
    await resolved(t, assetId, 'config_change', 4, DAY, { status: 'open', resolvedAt: null }) // not resolved
    const s = await fixTimeSummary(t.db, tenantId)
    const by = new Map(s.time_to_resolve.map((r) => [r.type, r]))
    assert.deepEqual(by.get('port_opened'), { type: 'port_opened', resolved: 4, median_hours: 2.5, reliable: false })
    assert.deepEqual(by.get('new_device'), { type: 'new_device', resolved: 3, median_hours: 5, reliable: false })
    assert.deepEqual(by.get('exposure'), { type: 'exposure', resolved: 150, median_hours: 75.5, reliable: true })
    assert.equal(by.has('config_change'), false)
    assert.deepEqual(s.time_to_resolve.map((r) => r.type), ['exposure', 'port_opened', 'new_device'], 'most resolved first')
    assert.equal(typeof s.time_to_resolve[0]!.resolved, 'number')
    assert.equal(s.min_resolved, MIN_RESOLVED)
  } finally { t.close() }
})

test('open work, overdue, due in 7 days, by effort, and on time in 30 days (types and rounding as before)', async () => {
  const { t, tenantId, assetId } = await world()
  try {
    const open = (type: string, severity: string, firstSeenAgo: number, details: Record<string, unknown> = {}) =>
      seedEvent(t.db, { assetId, eventType: type, severity, details, firstSeen: ago(firstSeenAgo) } as never)
    await open('exposure', 'low', HOUR)                          // fix 180 d: far from due
    await open('new_device', 'low', 160 * HOUR)                  // review 168 h: due in 8 h
    await open('new_device', 'low', 200 * HOUR)                  // overdue by 32 h
    await open('cti_match', 'high', 30 * HOUR, { match_kind: 'ioc' })   // compromise 24 h: overdue, 4 h of work
    await resolved(t, assetId, 'new_device', 10, 5 * HOUR)       // first seen 15 h ago, due in 153 h: on time
    await resolved(t, assetId, 'new_device', 199, HOUR)          // due 31 h ago, resolved 1 h ago: late
    await resolved(t, assetId, 'exposure', 2, 40 * DAY)          // older than 30 days: not in on_time, but in the 90-day median
    await resolved(t, assetId, 'new_device', 3, 2 * DAY, { status: 'false_positive' })   // a decision, not a fix: left out
    const s = await fixTimeSummary(t.db, tenantId)
    assert.deepEqual(s.open, { count: 4, hours: 5 })
    assert.deepEqual(s.overdue, { count: 2, hours: 4.3 })
    // the compromise (P1) is a fix past its SLA; the new device (P4) is a review, left out
    assert.deepEqual(s.overdue_fixes, { count: 1, hours: 4 })
    assert.deepEqual(s.due_7d, { count: 1, hours: 0.3 })
    // the two open new devices are reviews (P4), one overdue: the dashboard counts them once, as Unreviewed devices
    assert.deepEqual(s.new_device_reviews, { open: 2, hours: 0.5, overdue: 1, overdue_hours: 0.3 })
    assert.deepEqual(s.by_effort.map((e) => [e.key, e.open, e.hours, e.overdue, e.due_7d, e.hours_each]), [
      ['investigate', 1, 4, 1, 0, 4], ['exposure', 1, 0.5, 0, 0, 0.5], ['review', 2, 0.5, 1, 1, 0.25],
    ])
    assert.equal(typeof s.open.count, 'number')
    assert.equal(typeof s.by_effort[0]!.open, 'number')
    assert.deepEqual(s.on_time_30d, { resolved: 2, on_time: 1, pct: 50 })
    assert.deepEqual(s.time_to_resolve.filter((r) => r.type === 'exposure').map((r) => [r.resolved, r.median_hours]), [[1, 2]])
    // no tenant: the platform view sees the same alerts; none open or resolved gives zeros and a null percent
    assert.equal((await fixTimeSummary(t.db, undefined)).open.count, 4)
    const empty = await fixTimeSummary(t.db, (await seedTenant(t.db)))
    assert.deepEqual([empty.open, empty.on_time_30d, empty.by_effort, empty.time_to_resolve], [{ count: 0, hours: 0 }, { resolved: 0, on_time: 0, pct: null }, [], []])
  } finally { t.close() }
})

test('an alert reopened restarts its fix-time clock: it is measured from the reopen', async () => {
  const { t, tenantId, assetId } = await world()
  try {
    await resolved(t, assetId, 'port_opened', 100, HOUR, { reopenedAt: ago(10 * HOUR) })   // first seen 101 h ago, reopened 10 h ago, resolved 1 h ago: 9 h
    await resolved(t, assetId, 'port_opened', 1, 5 * HOUR, { firstSeen: ago(3 * HOUR), resolvedAt: ago(5 * HOUR) })   // resolved before it started: left out
    const s = await fixTimeSummary(t.db, tenantId)
    assert.deepEqual(s.time_to_resolve, [{ type: 'port_opened', resolved: 1, median_hours: 9, reliable: false }])
  } finally { t.close() }
})

test('expectedTimeToResolve: the tenant median once enough alerts are resolved, else null', async () => {
  const { t, tenantId, other, assetId } = await world()
  try {
    assert.equal(await expectedTimeToResolve(t.db, null, 'exposure'), null)
    for (let h = 1; h <= MIN_RESOLVED - 1; h++) await resolved(t, assetId, 'exposure', h, DAY)
    assert.equal(await expectedTimeToResolve(t.db, tenantId, 'exposure'), null, 'one short of the minimum')
    await resolved(t, assetId, 'exposure', 10, DAY)
    assert.deepEqual(await expectedTimeToResolve(t.db, tenantId, 'exposure'), { median_hours: 5.5, resolved: 10 })
    assert.equal(await expectedTimeToResolve(t.db, tenantId, 'port_opened'), null)
    assert.equal(await expectedTimeToResolve(t.db, other, 'exposure'), null)
  } finally { t.close() }
})

test('time to resolve reads at most two rows per alert type, however many were resolved', async () => {
  const w = await world()
  try {
    for (let h = 1; h <= 150; h++) await resolved(w.t, w.assetId, 'cve_detected', h, HOUR)
    await resolved(w.t, w.assetId, 'exposure', 3, HOUR)
    const rows = await timeToResolveRows(w.t.db, eq(assets.tenantId, w.tenantId), 'cve_detected')
    assert.ok(rows.length <= 2, `rows read: ${rows.length}`)
    assert.ok(rows.every((r) => Number(r.n) === 150))
    // 150 values of 1..150 hours: the mean of the 75th and 76th
    assert.deepEqual(await expectedTimeToResolve(w.t.db, w.tenantId, 'cve_detected'), { median_hours: 75.5, resolved: 150 })
    const all = await timeToResolveRows(w.t.db, eq(assets.tenantId, w.tenantId))
    assert.ok(all.length <= 3, `rows read for two types: ${all.length}`)
  } finally { w.t.close() }
})
