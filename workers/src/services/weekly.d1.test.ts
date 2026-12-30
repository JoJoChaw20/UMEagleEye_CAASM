// services/weekly.ts on D1. Postgres original (364f9c0): one statement per tenant with jsonb_to_recordset, count(*) FILTER,
// jsonb_build_object, percentile_cont(0.5) WITHIN GROUP, extract(epoch ...), GREATEST and ::int casts.
// A week is Monday 00:00 to Monday 00:00 in Malaysia time (lib/weekly.ts weekBounds): Sunday 16:00 UTC to Sunday 16:00 UTC.
// Expected values are counted by hand from the seed below.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { ctiIndicators, eventCtiIndicators, postureMetrics, tiEvents, weeklySnapshots } from '../db/schema.d1'
import { MAX_BACKFILL, computeWeeks, recordWeeks, weeklyView } from './weekly'
import { isoWeek, weekStartOf } from '../lib/weekly'

const at = (s: string) => new Date(s)

async function seedWeek() {
  const t = testDb()
  const tenantId = await seedTenant(t.db, { createdAt: at('2026-11-02T00:00:00Z') } as never)
  const other = await seedTenant(t.db)
  const host = await seedAsset(t.db, { tenantId, hostname: 'host', createdAt: at('2026-11-01T00:00:00Z') } as never)
  const otherHost = await seedAsset(t.db, { tenantId: other, hostname: 'other', createdAt: at('2026-11-01T00:00:00Z') } as never)
  // assets: A2 added in the week; A3 after it; A4 retired before it ended; A5 retired after; A6 archived and not seen since; A7 archived but seen since
  await seedAsset(t.db, { tenantId, hostname: 'a2', createdAt: at('2026-11-17T00:00:00Z') } as never)
  await seedAsset(t.db, { tenantId, hostname: 'a3', createdAt: at('2026-11-23T00:00:00Z') } as never)
  await seedAsset(t.db, { tenantId, hostname: 'a4', createdAt: at('2026-10-01T00:00:00Z'), lifecycle: 'retired', lifecycleAt: at('2026-11-10T00:00:00Z') } as never)
  await seedAsset(t.db, { tenantId, hostname: 'a5', createdAt: at('2026-10-01T00:00:00Z'), lifecycle: 'retired', lifecycleAt: at('2026-11-23T00:00:00Z') } as never)
  await seedAsset(t.db, { tenantId, hostname: 'a6', createdAt: at('2026-10-01T00:00:00Z'), archivedAt: at('2026-11-10T00:00:00Z'), lastScanned: at('2026-10-01T00:00:00Z') } as never)
  await seedAsset(t.db, { tenantId, hostname: 'a7', createdAt: at('2026-10-01T00:00:00Z'), archivedAt: at('2026-11-10T00:00:00Z'), lastScanned: at('2026-11-12T00:00:00Z') } as never)
  await seedAsset(t.db, { tenantId, hostname: 'a8', createdAt: at('2026-10-01T00:00:00Z') } as never)

  const ev = (over: Record<string, unknown>) => seedEvent(t.db, { assetId: host, eventType: 'new_device', severity: 'low', details: {}, updatedAt: at('2026-11-18T00:00:00Z'), ...over } as never)
  const e: Record<string, string> = {}
  e.e1 = await ev({ firstSeen: at('2026-11-15T15:59:59.000Z') })                       // before the week, still open
  e.e2 = await ev({ firstSeen: at('2026-11-15T16:00:00.000Z') })                       // first instant of the week; due exactly at its end
  e.e3 = await ev({ eventType: 'exposure', severity: 'critical', firstSeen: at('2026-11-22T15:59:59.999Z') })  // last instant of the week
  e.e4 = await ev({ firstSeen: at('2026-11-22T16:00:00.000Z') })                       // next week: not counted at all
  e.e5 = await ev({ status: 'resolved', firstSeen: at('2026-11-10T00:00:00Z'), resolvedAt: at('2026-11-18T10:00:00Z') })   // 202 h, after its due date
  e.e6 = await ev({ status: 'resolved', firstSeen: at('2026-11-17T00:00:00Z'), resolvedAt: at('2026-11-17T06:00:00Z') })   // 6 h, on time
  e.e7 = await ev({ status: 'false_positive', firstSeen: at('2026-11-12T00:00:00Z'), resolvedAt: at('2026-11-19T00:00:00Z') })
  e.e8 = await ev({ eventType: 'cti_match', severity: 'high', details: { match_kind: 'sighting' }, firstSeen: at('2026-11-18T00:00:00Z') })
  e.e9 = await ev({ eventType: 'cve_detected', severity: 'high', details: { kev: true }, firstSeen: at('2026-11-19T00:00:00Z') })   // JSON true
  e.e10 = await ev({ eventType: 'cve_detected', severity: 'medium', status: 'resolved', firstSeen: at('2026-11-16T00:00:00Z'), resolvedAt: at('2026-11-25T00:00:00Z') })
  e.e11 = await ev({ status: 'resolved', firstSeen: at('2026-11-01T00:00:00Z'), updatedAt: at('2026-11-18T00:00:00Z') })       // closed, no resolved date
  e.e12 = await ev({ firstSeen: at('2026-10-01T00:00:00Z') })                          // long overdue
  await seedEvent(t.db, { assetId: otherHost, eventType: 'exposure', severity: 'critical', firstSeen: at('2026-11-18T00:00:00Z') } as never)

  // posture snapshots: the last of the week counts; a platform row and the next week's do not
  const snap = (score: number, ts: string, tid: string | null = tenantId) => t.db.insert(postureMetrics).values({ tenantId: tid, overallScore: score, timestamp: at(ts) } as never)
  await snap(60, '2026-11-17T00:00:00Z'); await snap(75, '2026-11-22T15:59:59.000Z'); await snap(10, '2026-11-22T16:00:00.000Z'); await snap(99, '2026-11-20T00:00:00Z', null)

  // MyCERT advisories published in the week, and the ones an open alert is linked to
  const adv = async (ext: string, published: string, origin: string | null = 'mycert') =>
    (await t.db.insert(tiEvents).values({ title: ext, status: 'published', origin, externalId: ext, publishedAt: at(published) } as never).returning({ id: tiEvents.tiEventId }))[0]!.id
  const te1 = await adv('m1', '2026-11-17T00:00:00Z'); const te2 = await adv('m2', '2026-11-22T15:59:59.999Z')
  await adv('m3', '2026-11-22T16:00:00.000Z'); await adv('x1', '2026-11-18T00:00:00Z', null)
  const ind = async (value: string, tiEventId: string) =>
    (await t.db.insert(ctiIndicators).values({ source: 'MyCERT', indicatorType: 'hash', value, tiEventId } as never).returning({ id: ctiIndicators.indicatorId }))[0]!.id
  const i1 = await ind('h1', te1); const i2 = await ind('h2', te2)
  await t.db.insert(eventCtiIndicators).values([{ eventId: e.e9!, indicatorId: i1 }, { eventId: e.e8!, indicatorId: i1 }, { eventId: e.e5!, indicatorId: i2 }] as never)
  return { t, tenantId, other, host, e }
}

test("weekly snapshot groups by ISO week like date_trunc('week') (Monday 00:00 Malaysia time, the instants either side)", async () => {
  const { t, tenantId } = await seedWeek()
  try {
    const res = await computeWeeks(t.db, tenantId, ['2026-11-16'], new Map([['2026-11-09', 6]]))
    assert.deepEqual([...res.keys()], ['2026-11-16'])
    const m = res.get('2026-11-16')!
    assert.deepEqual(m, {
      assets_total: 5, assets_added: 1, assets_removed: 2,
      open_end: 7,
      open_by_tier: { 1: 1, 2: 1, 3: 2, 4: 3 },
      open_by_severity: { critical: 1, high: 2, medium: 1, low: 3 },
      open_by_type: { new_device: 3, exposure: 1, cti_match: 1, cve_detected: 2 },
      overdue_end: 3,       // e1 (due one second before the end), e8, e12; e2 is due exactly at the end, not before it
      overdue_fix_end: 1,   // of those, the fixes (P1 to P3): e8 (a high sighting, P1); e1 and e12 are new-device reviews (P4)
      new: 6, resolved: 2, closed_other: 1,
      median_resolve_hours: 104, on_time: 1, on_time_pct: 50,
      kev_open_end: 1, sightings_new: 1,
      mycert_new: 2, mycert_touching: 1,
      posture_score: 75,
    })
    // types the API sends: all numbers (or null), never strings
    for (const [k, v] of Object.entries(m)) assert.ok(v === null || typeof v === 'number' || typeof v === 'object', k)
    assert.equal(typeof m.open_end, 'number')
    assert.equal(typeof m.posture_score, 'number')

    // the week before: e1 is its last second, e2 is not in it, and no prior totals means removed is null
    const before = (await computeWeeks(t.db, tenantId, ['2026-11-09'])).get('2026-11-09')!
    assert.equal(before.assets_removed, null)
    assert.equal(before.new, 3)              // e5 (Nov 10), e7 (Nov 12) and e1 (Nov 15 15:59:59, the last second of that week); e2 starts the next
    assert.equal(before.posture_score, null)
    assert.equal(before.median_resolve_hours, null)
    assert.equal(before.on_time_pct, null)
    // several weeks in one call, and none
    const two = await computeWeeks(t.db, tenantId, ['2026-11-09', '2026-11-16'])
    assert.equal(two.size, 2)
    assert.equal((await computeWeeks(t.db, tenantId, [])).size, 0)
    assert.equal(isoWeek('2026-11-16'), '2026-W47')
    assert.equal(weekStartOf(new Date('2026-11-15T15:59:59Z')), '2026-11-09')
    assert.equal(weekStartOf(new Date('2026-11-15T16:00:00Z')), '2026-11-16')
  } finally { t.close() }
})

test('median resolve time rounds to one decimal, half away from zero, like Postgres', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const host = await seedAsset(t.db, { tenantId, hostname: 'h' })
    // two resolved in the week: 0.125 h and 0.25 h: median 0.1875 -> 0.2; and a second week with 0.25 h alone -> 0.3 (x.x5 boundary)
    const hrs = (n: number) => n * 3_600_000
    const base = Date.parse('2026-11-17T00:00:00Z')
    const one = async (h: number, start: number) => seedEvent(t.db, { assetId: host, eventType: 'new_device', severity: 'low', status: 'resolved', firstSeen: new Date(start), resolvedAt: new Date(start + hrs(h)) } as never)
    await one(0.125, base); await one(0.25, base + hrs(2))
    assert.equal((await computeWeeks(t.db, tenantId, ['2026-11-16'])).get('2026-11-16')!.median_resolve_hours, 0.2)
    await one(0.25, base + hrs(24 * 8))      // week of Nov 23: a lone 0.25 h
    assert.equal((await computeWeeks(t.db, tenantId, ['2026-11-23'])).get('2026-11-23')!.median_resolve_hours, 0.3)
  } finally { t.close() }
})

test('recordWeeks records the missing finished weeks once, live and backfilled, and weeklyView lists them newest first', async () => {
  const { t, tenantId } = await seedWeek()
  try {
    const now = at('2026-11-23T10:00:00Z')      // Monday 18:00 Malaysia: the week of Nov 16 ended 18 hours ago
    const r = await recordWeeks(t.db, now)
    assert.equal(r.weeks, 3)                    // Nov 2, Nov 9, Nov 16: from the tenant's first week; the other tenant is new (created now)
    assert.ok(r.tenants >= 1)
    assert.deepEqual(r.live, [{ tenantId, weekStart: '2026-11-16' }])
    const saved = await t.db.select().from(weeklySnapshots)
    const mine = saved.filter((s) => s.tenantId === tenantId).sort((a, b) => a.weekStart.localeCompare(b.weekStart))
    assert.deepEqual(mine.map((s) => [s.weekStart, s.backfilled]), [['2026-11-02', true], ['2026-11-09', true], ['2026-11-16', false]])
    const live = mine[2]!.metrics as Record<string, unknown>
    assert.equal(live.open_end, 7)
    assert.equal(live.baseline_pct, null)       // the live week carries today's baseline: no assessed computer here
    assert.equal(live.baseline_at_target, null)
    assert.equal(typeof (mine[0]!.metrics as Record<string, unknown>).open_end, 'number')
    // a second run finds nothing to add
    const again = await recordWeeks(t.db, now)
    assert.equal(again.weeks, 0)
    assert.equal((await t.db.select().from(weeklySnapshots)).length, saved.length)
    assert.ok(MAX_BACKFILL >= 3)

    // the view: newest first, limit, and this week so far (nothing seeded in the real current week)
    const view = await weeklyView(t.db, tenantId, 2)
    assert.deepEqual(view.weeks.map((w) => w.week_start), ['2026-11-16', '2026-11-09'])
    assert.equal(view.weeks[0]!.backfilled, false)
    assert.equal(view.current.week_start, weekStartOf(new Date()))
    assert.equal(typeof view.current.metrics.open_end, 'number')
    assert.equal(typeof view.current.metrics.assets_total, 'number')
  } finally { t.close() }
})
