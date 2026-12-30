// services/reportData.ts: one payload per report type (docs/plans/2026-12-31-reports-split-design.md §10, §13), on the
// seeded world of the report tests (db/testing/reportWorld.ts).
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedTenant } from '../db/testing/seed'
import { DEVICE_OWNER, seedReportWorld } from '../db/testing/reportWorld'
import { postureMetrics } from '../db/schema.d1'
import { GUIDE_TARGETS } from '../lib/reportRules'
import { buildReportData } from './reportData'
import { reportState } from './reportState'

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

test('all organisations weekly has no week table', async () => {
  const w = await seedReportWorld()
  try {
    const d: any = await buildReportData(w.t.db, undefined, 'weekly', null, 'en')
    assert.equal(d.weekly.week_vs_week, null)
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
    }
  } finally { t.close() }
})
