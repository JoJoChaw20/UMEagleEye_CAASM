// services/reportData.ts: one payload per report type (docs/plans/2026-12-31-reports-split-design.md §10, §13), on the
// seeded world of the report tests (db/testing/reportWorld.ts).
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { DAY, DEVICE_OWNER, ago, seedReportWorld } from '../db/testing/reportWorld'
import { postureMetrics } from '../db/schema.d1'
import { GUIDE_TARGETS } from '../lib/reportRules'
import { buildReportData } from './reportData'
import { reportState } from './reportState'
import { periodFacts } from './reportPeriodFacts'

test('each type carries only its own part, and names no device owner and no email', async () => {
  const w = await seedReportWorld()
  try {
    for (const type of ['executive', 'weekly', 'monthly'] as const) {
      const d: any = await buildReportData(w.t.db, w.tenantId, type, null, 'en')
      assert.equal(d.report_type, type)
      assert.equal(d.organisation, 'Lab network')
      assert.deepEqual(['executive', 'weekly', 'monthly'].filter(k => d[k] != null), [type])
      assert.deepEqual(d.guide, GUIDE_TARGETS)
      for (const gone of ['event_by_type', 'top_assets', 'cti_summary', 'story', 'open_advisories', 'sla_breaches']) assert.equal(d[gone], undefined, gone)
      const text = JSON.stringify(d)
      assert.ok(!text.includes(DEVICE_OWNER), `${type}: device owner`)
      assert.ok(!text.includes('@'), `${type}: an email`)
    }
  } finally { w.t.close() }
})

test('state figures equal the pages, and the executive asks for the decisions that apply', async () => {
  const w = await seedReportWorld()
  try {
    const d: any = await buildReportData(w.t.db, w.tenantId, 'executive', null, 'en')
    assert.deepEqual(d.state, await reportState(w.t.db, w.tenantId))
    const stats = await w.json('/events/stats/summary')
    assert.deepEqual(d.state.by_tier, stats.by_tier)
    assert.equal(d.verdict.level, 'critical')                   // a possible break-in is open
    assert.ok(d.executive.top_risks.length <= 3 && d.executive.top_risks[0].tier === 1)
    assert.equal(d.executive.decisions[0].code, 'assign_threats')
    assert.equal(d.executive.decisions[0].n, 1)                 // the P1 has no one; the P2 is alice's
    assert.equal(d.executive.posture_history.length, 30)
    assert.deepEqual(d.executive.compliance.map((c: any) => c.framework), ['rmit', 'pdpa', 'iso'])
  } finally { w.t.close() }
})

test('week vs week uses fixes past SLA apart from reviews, and the v2 score', async () => {
  const w = await seedReportWorld()
  try {
    const now = new Date()
    // an old-formula snapshot inside last week: the week table must not show it
    await w.t.db.insert(postureMetrics).values({ tenantId: w.tenantId, overallScore: 5, timestamp: new Date(now.getTime() - 5 * 86_400_000) } as never)
    const d: any = await buildReportData(w.t.db, w.tenantId, 'weekly', null, 'en', now)
    const keys = d.weekly.week_vs_week.map((c: any) => c.key)
    assert.ok(keys.includes('overdue_fix_end') && keys.includes('overdue_review_end'))
    const score = d.weekly.week_vs_week.find((c: any) => c.key === 'posture_score')
    assert.ok(score.now != null && score.now !== 5)
    assert.equal(d.period.type, 'weekly')
    assert.equal(d.weekly.tiles.p1.now, 1)
    assert.equal(d.weekly.tiles.fixes_past_sla.now, 4)
    assert.deepEqual(d.weekly.late_by_owner[0].handler, null)
    assert.equal(d.weekly.reviews_by_kind.new_device, 1)
  } finally { w.t.close() }
})

test('all organisations is the portfolio summary, with everyone\'s open work in the state', async () => {
  const w = await seedReportWorld()
  try {
    const d: any = await buildReportData(w.t.db, undefined, 'weekly', null, 'en')
    assert.equal(d.weekly, undefined)
    assert.deepEqual(d.portfolio.tenants.map((r: any) => r.organisation), ['Lab network', 'Other org'])
    assert.equal(d.organisation, null)
    assert.equal(d.state.by_tier['1'], 2)                     // both organisations' possible break-ins
  } finally { w.t.close() }
})

test('a manual monthly made mid-month covers the month before, with open work as of now', async () => {
  const w = await seedReportWorld()
  try {
    const d: any = await buildReportData(w.t.db, w.tenantId, 'monthly', null, 'ms', new Date('2026-12-15T04:00:00Z'))
    assert.equal(d.period.month, '2026-11')
    assert.equal(d.language, 'ms')
    assert.deepEqual(d.state, await reportState(w.t.db, w.tenantId))
    assert.deepEqual(d.monthly.scorecard.map((s: any) => s.key), ['posture', 'critical_threats', 'fixes_past_sla', 'sla_attainment', 'on_time', 'median_fix'])
    assert.deepEqual(d.monthly.scorecard.map((s: any) => s.guide), [80, 0, 0, 95, null, null])
    assert.deepEqual(d.monthly.by_priority.map((p: any) => p.tier), [1, 2, 3, 4])
    assert.ok(d.monthly.frameworks.rmit && d.monthly.frameworks.pdpa && d.monthly.frameworks.iso)
    assert.equal(d.monthly.hotspots[0].asset, 'srv-01')
  } finally { w.t.close() }
})

test('the urgent change decision stays when a P1 sits on a retired device', async () => {
  const w = await seedReportWorld()
  try {
    const old = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'old-01', lifecycle: 'retired' } as never)
    await seedEvent(w.t.db, { assetId: old, eventType: 'cti_match', severity: 'high', details: { match_kind: 'ioc' } } as never)
    await seedEvent(w.t.db, { assetId: w.srv, eventType: 'cve_detected', severity: 'high', details: { shape: 'package', package_name: 'zlib', kev: true, kev_count: 1 } } as never)
    const d: any = await buildReportData(w.t.db, w.tenantId, 'executive', null, 'en')
    assert.deepEqual(d.executive.decisions.find((x: any) => x.code === 'urgent_change'), { code: 'urgent_change', n: 1 })
  } finally { w.t.close() }
})

// The backlog is opened against closed (fixed, or set aside as a false alarm or an accepted risk), in the Executive as
// in the Weekly; the Executive still says how many were fixed
test('the Executive backlog counts every closure, with the fixes apart', async () => {
  const w = await seedReportWorld()
  try {
    await seedEvent(w.t.db, { assetId: w.pc, eventType: 'exposure', severity: 'low', details: {}, status: 'false_positive', firstSeen: ago(9 * DAY), resolvedAt: ago(2 * DAY) } as never)
    const d: any = await buildReportData(w.t.db, w.tenantId, 'executive', null, 'en')
    assert.deepEqual([d.executive.fixed_30d, d.executive.closed_30d], [2, 3])
    const wk: any = await buildReportData(w.t.db, w.tenantId, 'weekly', null, 'en')
    assert.equal(wk.weekly.changes.fixed, wk.weekly.tiles.resolved.now)
  } finally { w.t.close() }
})

// Staging: "up 80 points on the week before" rested on one late fix. The tiles carry the counts behind the earlier
// figure so the PDF can say "then 0 of 1 on time" when it rests on few fixes.
test('the on-time tiles carry the earlier period\'s counts behind its figure', async () => {
  const w = await seedReportWorld()
  try {
    // a fix closed late in the week before
    await seedEvent(w.t.db, { assetId: w.pc, eventType: 'exposure', severity: 'high', details: {}, status: 'resolved', firstSeen: ago(40 * DAY), resolvedAt: ago(9 * DAY) } as never)
    for (const type of ['executive', 'weekly'] as const) {
      const d: any = await buildReportData(w.t.db, w.tenantId, type, null, 'en')
      const prev = await periodFacts(w.t.db, w.tenantId, d.period.prevStart, d.period.prevEnd)
      const base = type === 'executive' ? d.executive.on_time_then_of : d.weekly.tiles.on_time_then_of
      const then = type === 'executive' ? d.executive.on_time_then : d.weekly.tiles.on_time_pct.then
      assert.deepEqual(base, { on_time: prev.resolved_on_time, of: prev.fixes_resolved }, type)
      assert.equal(then, prev.fixes_resolved ? Math.round((100 * base.on_time) / base.of) : null, type)
    }
  } finally { w.t.close() }
})

// November 2026 starts on a Sunday: Monday weeks would reach back into October and on into December. The trend's weeks
// are 7-day spans from the 1st, the last one shorter, all inside the month (Malaysia time).
test('the Monthly trend weeks stay inside the month', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId, hostname: 'pc' })
    for (const at of ['2026-10-30T10:00:00Z', '2026-10-31T17:00:00Z', '2026-11-30T15:00:00Z', '2026-11-30T17:00:00Z']) {
      await seedEvent(t.db, { assetId: a, eventType: 'exposure', severity: 'low', details: {}, firstSeen: new Date(at) } as never)
    }
    const d: any = await buildReportData(t.db, tenantId, 'monthly', null, 'en', new Date('2026-12-15T04:00:00Z'))
    const weeks = d.monthly.trends.weeks
    assert.deepEqual(weeks.map((x: any) => [x.week_start, x.week_end]), [
      ['2026-11-01', '2026-11-07'], ['2026-11-08', '2026-11-14'], ['2026-11-15', '2026-11-21'], ['2026-11-22', '2026-11-28'], ['2026-11-29', '2026-11-30']])
    // 1 Nov 01:00 and 30 Nov 23:00 Malaysia time are in; 30 Oct and 1 Dec are not
    assert.equal(weeks.reduce((n: number, x: any) => n + x.opened, 0), 2)
    assert.deepEqual([weeks[0].opened, weeks[4].opened], [1, 1])
  } finally { t.close() }
})

test('the Monthly devices line counts those added and removed in the month, and the fix deadlines in force', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db, { slaPolicy: { critical: 72 } } as never)
    await seedAsset(t.db, { tenantId, hostname: 'kept', createdAt: new Date('2026-06-01T00:00:00Z') } as never)
    await seedAsset(t.db, { tenantId, hostname: 'new', createdAt: new Date('2026-11-10T00:00:00Z') } as never)
    // added and retired in the month: counted as both
    await seedAsset(t.db, { tenantId, hostname: 'brief', createdAt: new Date('2026-11-03T00:00:00Z'), lifecycle: 'retired', lifecycleAt: new Date('2026-11-20T00:00:00Z') } as never)
    await seedAsset(t.db, { tenantId, hostname: 'gone-before', createdAt: new Date('2026-01-01T00:00:00Z'), lifecycle: 'disposed', lifecycleAt: new Date('2026-10-05T00:00:00Z') } as never)
    await seedAsset(t.db, { tenantId, hostname: 'lost', createdAt: new Date('2026-01-01T00:00:00Z'), lifecycle: 'lost', lifecycleAt: new Date('2026-11-25T00:00:00Z') } as never)
    const d: any = await buildReportData(t.db, tenantId, 'monthly', null, 'en', new Date('2026-12-15T04:00:00Z'))
    assert.deepEqual([d.monthly.coverage.devices, d.monthly.coverage.added, d.monthly.coverage.removed], [2, 2, 2])
    assert.deepEqual(d.monthly.sla_hours.critical, [72, 72])
    assert.deepEqual(d.monthly.sla_hours.compromise, [24, 24])
    assert.deepEqual(Object.keys(d.monthly.sla_hours), ['compromise', 'kev_exposed', 'kev', 'critical', 'high', 'medium', 'low', 'review'])
    // every organisation: the portfolio says their deadlines differ
    await seedTenant(t.db, { slaPolicy: { critical: 480 } } as never)
    const all: any = await buildReportData(t.db, undefined, 'monthly', null, 'en', new Date('2026-12-15T04:00:00Z'))
    assert.equal(all.portfolio.sla_differs, true)
  } finally { t.close() }
})

test('an organisation with nothing yet gets a stable report of every type', async () => {
  const t = testDb()
  try {
    const empty = await seedTenant(t.db)
    for (const type of ['executive', 'weekly', 'monthly'] as const) {
      const d: any = await buildReportData(t.db, empty, type, null, 'en')
      assert.equal(d.verdict.level, 'stable', type)
      assert.equal(d.state.open_total, 0)
      assert.equal(d.state.posture.score, 100)
    }
  } finally { t.close() }
})

test('a report for a large tenant stays within D1 limits (3000 assets, 6000 alerts, 600 advisories), every type', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    t.raw.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000)
      INSERT INTO assets (asset_id, tenant_id, hostname, device_type, criticality_score, is_internet_facing)
      SELECT 'a-' || i, '${tenantId}', 'h' || i, CASE i % 3 WHEN 0 THEN 'server' WHEN 1 THEN 'workstation' ELSE 'network' END, 1 + i % 10, i % 7 = 0 FROM n`)
    t.raw.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6000)
      INSERT INTO events (event_id, asset_id, event_type, severity, details, composite_risk_score)
      SELECT 'e-' || i, 'a-' || (1 + i % 3000), CASE i % 4 WHEN 0 THEN 'cve_detected' WHEN 1 THEN 'exposure' WHEN 2 THEN 'new_device' ELSE 'port_opened' END,
        CASE i % 4 WHEN 0 THEN 'critical' WHEN 1 THEN 'high' WHEN 2 THEN 'medium' ELSE 'low' END,
        CASE WHEN i % 4 = 0 THEN json_object('shape', 'package', 'package_name', 'p' || (i % 50), 'package_version', '1.0', 'fix_to', '1.1', 'fixable_count', 1, 'cve_count', 2) ELSE '{}' END,
        CASE WHEN i % 4 = 0 THEN 5 + (i % 40) / 10.0 END FROM n`)
    t.raw.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 600)
      INSERT INTO advisories (event_id, summary, recommended_action) SELECT 'e-' || i, 's' || i, 'r' FROM n`)
    for (const type of ['executive', 'weekly', 'monthly'] as const) {
      t.stats.statements = 0
      const d: any = await buildReportData(t.db, tenantId, type, null, 'en')
      assert.equal(d.state.open_total, 6000)
      assert.ok(t.stats.statements < 120, `a ${type} report is ${t.stats.statements} statements`)
      // the Weekly lists the top 5 upgrades, the Monthly the top 10 (design §9.2, §9.3)
      if (type === 'weekly') assert.equal(d.weekly.sbom.top_upgrades.length, 5)
      if (type === 'monthly') assert.equal(d.monthly.vulnerabilities.top_upgrades.length, 10)
    }
  } finally { t.close() }
})
