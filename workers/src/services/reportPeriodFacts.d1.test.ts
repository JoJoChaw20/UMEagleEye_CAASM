// services/reportPeriodFacts.ts: the closed week or month (docs/plans/2026-12-31-reports-split-design.md §7.3, §7.4).
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { DAY, ago } from '../db/testing/reportWorld'
import { periodFacts } from './reportPeriodFacts'
import { slaPerformanceBetween } from './slaPerformance'

// A medium exposure is a P3 fix with a 90-day SLA: first seen 92 days ago, it fell due 2 days ago.
async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'pc-01' })
  const ev = (over: Record<string, unknown>) => seedEvent(t.db, { assetId, eventType: 'exposure', severity: 'medium', details: {}, ...over } as never)
  const now = Date.now()
  const start = ago(7 * DAY, now).toISOString()
  const end = new Date(now).toISOString()
  // due in the window: fixed in time, fixed late, still open
  await ev({ firstSeen: ago(92 * DAY), status: 'resolved', resolvedAt: ago(3 * DAY) })
  await ev({ firstSeen: ago(93 * DAY), status: 'resolved', resolvedAt: ago(1 * DAY) })
  await ev({ firstSeen: ago(94 * DAY) })
  // due long before the window, still open: 10, 45 and 120 days late
  await ev({ firstSeen: ago(100 * DAY) })
  await ev({ firstSeen: ago(135 * DAY) })
  await ev({ firstSeen: ago(210 * DAY) })
  // a false positive due in the window is a decision, not a fix: left out of the attainment
  await ev({ firstSeen: ago(91 * DAY), status: 'false_positive', resolvedAt: ago(2 * DAY) })
  // new devices: one inside the window, one before it
  await ev({ eventType: 'new_device', severity: 'low', firstSeen: ago(1 * DAY) })
  await ev({ eventType: 'new_device', severity: 'low', firstSeen: ago(20 * DAY) })
  return { t, tenantId, start, end }
}

test('attainment counts what fell due, still-open late alerts included', async () => {
  const w = await world()
  try {
    const f = await periodFacts(w.t.db, w.tenantId, w.start, w.end)
    assert.deepEqual([f.fell_due, f.met_by_due, f.attainment_pct], [3, 1, 33])
    const p3 = f.by_priority.find(p => p.tier === 3)!
    assert.deepEqual([p3.fell_due, p3.met, p3.attainment_pct], [3, 1, 33])
    assert.deepEqual([f.resolved, f.resolved_on_time, f.on_time_pct, f.closed_other], [2, 1, 50, 1])
  } finally { w.t.close() }
})

test('late now by age band', async () => {
  const w = await world()
  try {
    const f = await periodFacts(w.t.db, w.tenantId, w.start, w.end)
    // the 10-day one and the window's open one (4 days late) are both up to 30 days
    assert.deepEqual(f.by_priority.find(p => p.tier === 3)!.late_now, { d0_30: 2, d31_90: 1, d90p: 1 })
    assert.deepEqual(f.by_priority.map(p => p.tier), [1, 2, 3, 4])
  } finally { w.t.close() }
})

test('changes count only the window', async () => {
  const w = await world()
  try {
    const f = await periodFacts(w.t.db, w.tenantId, w.start, w.end)
    assert.equal(f.changes.new_devices, 1)
    assert.equal(f.opened, 1)
    assert.deepEqual(f.packages, { opened: 0, closed: 0 })
  } finally { w.t.close() }
})

test('median time to fix equals the SLA performance window', async () => {
  const w = await world()
  try {
    const f = await periodFacts(w.t.db, w.tenantId, w.start, w.end)
    const sla = await slaPerformanceBetween(w.t.db, w.tenantId, w.start, w.end)
    assert.equal(f.median_fix_hours, sla.totals.mttr_hours)
    assert.equal(f.by_priority.find(p => p.tier === 3)!.median_fix_hours, sla.by_priority.find(p => p.tier === 3)!.mttr_hours)
    assert.ok(f.median_fix_hours! > 0)
  } finally { w.t.close() }
})

// The report needs only the SLA performance page's medians: the counts, MyCERT and two medians, not the page's 8 statements
test('the period facts run 4 statements, not the whole SLA performance page', async () => {
  const w = await world()
  try {
    w.t.stats.statements = 0
    await periodFacts(w.t.db, w.tenantId, w.start, w.end)
    assert.equal(w.t.stats.statements, 4)
  } finally { w.t.close() }
})

// "Fixes done on time" is about fixes (P1 to P3), as the tile says: a change review closed late (P4) is counted as
// fixed in the window, but neither lowers nor raises the on-time share. On staging, 870 late new-device reviews
// pulled it to 1%.
test('the on-time share counts fixes only, not change reviews', async () => {
  const w = await world()
  try {
    await seedEvent(w.t.db, { assetId: (await w.t.db.query.assets.findFirst())!.assetId, eventType: 'new_device', severity: 'low',
      details: {}, firstSeen: ago(60 * DAY), status: 'resolved', resolvedAt: ago(1 * DAY) } as never)
    const f = await periodFacts(w.t.db, w.tenantId, w.start, w.end)
    assert.deepEqual([f.resolved, f.resolved_on_time, f.on_time_pct], [3, 1, 50])
    // the fixes' own flow, for the Executive's pace: 2 fixes closed in the window, none first seen in it
    assert.deepEqual([f.fixes_resolved, f.fixes_opened], [2, 0])
  } finally { w.t.close() }
})
