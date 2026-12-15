// services/reportData.ts and services/reportStory.ts on D1. Postgres original (364f9c0): count(*)::int, count(*) FILTER,
// count(distinct ...)::int, `now() > due`, desc() on nullable columns (NULLs first in Postgres), inArray.
// Expected values are counted by hand from the seed below (priority = (5 - tier) x 1000 + score, see lib/priority.ts).
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { advisories, agents, ctiIndicators, postureMetrics, sboms, scanResults, weeklySnapshots } from '../db/schema.d1'
import { buildReportData } from './reportData'
import { buildReportStory, dueLabel } from './reportStory'
import { coverageFindings } from './coverageFindings'
import { storyText } from '../lib/storyText'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const T = storyText('en')
const ago = (ms: number) => new Date(Date.now() - ms)

async function seedReport() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const S1 = await seedAsset(t.db, { tenantId, hostname: 'srv-1', ipAddress: '10.0.0.1', owner: 'ann', deviceType: 'server', criticalityScore: 9, isInternetFacing: true, createdAt: ago(30 * DAY) } as never)
  const W1 = await seedAsset(t.db, { tenantId, hostname: 'pc-1', ipAddress: '10.0.0.2', deviceType: 'workstation', criticalityScore: 5, createdAt: ago(30 * DAY) } as never)
  const N1 = await seedAsset(t.db, { tenantId, hostname: 'sw-1', deviceType: 'network', criticalityScore: 3, createdAt: ago(30 * DAY) } as never)
  await seedAsset(t.db, { tenantId, hostname: 'old', deviceType: 'server', criticalityScore: 10, lifecycle: 'retired' } as never)
  const O1 = await seedAsset(t.db, { tenantId: other, hostname: 'other', deviceType: 'server', criticalityScore: 9, isInternetFacing: true })
  await t.db.insert(sboms).values({ assetId: S1 } as never)
  await t.db.insert(agents).values({ tenantId, name: 'agent', apiKeyHash: 'x', hostAssetId: S1, kind: 'host' } as never)

  const ev = (assetId: string, over: Record<string, unknown>) => seedEvent(t.db, { assetId, details: {}, ...over } as never)
  const first = { ev1: ago(40 * HOUR), ev2: ago(2 * DAY), ev3: ago(10 * DAY), ev4: ago(3 * DAY) }
  const ev1 = await ev(S1, { eventType: 'cve_detected', severity: 'critical', compositeRiskScore: '9.50', firstSeen: first.ev1,
    details: { shape: 'package', package_name: 'openssl', package_version: '3.0.1', fix_to: '3.0.9', fixable_count: 2, cve_count: 3, kev: true } })     // JSON true
  const ev2 = await ev(S1, { eventType: 'exposure', severity: 'high', firstSeen: first.ev2, details: { title: 'RDP exposed', port: 3389, fix: 'Close it' } })
  const ev3 = await ev(W1, { eventType: 'new_device', severity: 'low', firstSeen: first.ev3 })
  const ev4 = await ev(W1, { eventType: 'cve_detected', severity: 'medium', firstSeen: first.ev4, details: { package_name: 'zlib', package_version: '1.2.11', fix_versions: ['1.2.12'] } })
  await ev(N1, { eventType: 'new_device', severity: 'low', status: 'resolved', firstSeen: ago(5 * DAY), resolvedAt: ago(DAY) })
  await ev(O1, { eventType: 'exposure', severity: 'critical' })        // another tenant

  const adv = async (eventId: string, status: string, createdAt: Date, summary: string, over: Record<string, unknown> = {}) =>
    (await t.db.insert(advisories).values({ eventId, status, createdAt, summary, recommendedAction: `do ${summary}`, ...over } as never).returning({ id: advisories.advisoryId }))[0]!.id
  const adv1 = await adv(ev1, 'open', ago(5 * DAY), 'Patch openssl')
  const adv2 = await adv(ev2, 'in_progress', ago(DAY), 'Close RDP')
  await adv(ev3, 'resolved', ago(DAY), 'Name it', { resolvedAt: ago(HOUR) })

  await t.db.insert(postureMetrics).values([
    { tenantId, overallScore: 70, totalCriticalAssets: 1, timestamp: ago(2 * DAY) }, { tenantId, overallScore: 80, totalCriticalAssets: 1, timestamp: ago(DAY) },
    { tenantId: null, overallScore: 5, timestamp: ago(HOUR) },
  ] as never)
  await t.db.insert(ctiIndicators).values([
    { source: 'MyCERT', indicatorType: 'hash', value: 'a' }, { source: 'MyCERT', indicatorType: 'hash', value: 'b' }, { source: 'ThreatFox', indicatorType: 'hash', value: 'c' },
  ] as never)
  await t.db.insert(scanResults).values([
    { tenantId, scanType: 'active', hostsDiscovered: 7, startedAt: ago(2 * DAY) }, { tenantId, scanType: 'passive', hostsDiscovered: 3, startedAt: ago(5 * DAY) },
    { tenantId: other, scanType: 'active', hostsDiscovered: 99, startedAt: ago(HOUR) },
  ] as never)
  return { t, tenantId, other, S1, W1, N1, ev1, ev2, ev3, ev4, adv1, adv2, first }
}
const byKey = <R>(rows: R[], key: keyof R) => [...rows].sort((a, b) => String(a[key]).localeCompare(String(b[key])))

test('monthly report data matches a fixed seed exactly', async () => {
  const s = await seedReport()
  try {
    const d: any = await buildReportData(s.t.db, s.tenantId, 'monthly', null)
    // the facts of the tenant
    assert.deepEqual([d.report_type, d.language, d.posture_score, d.score_trend, d.total_assets, d.critical_assets, d.internet_facing],
      ['monthly', 'en', 80, 10, 3, 1, 1])
    assert.deepEqual([d.critical_events, d.high_events, d.medium_events, d.sbom_count, d.sla_breaches], [1, 1, 1, 1, 1])
    assert.deepEqual(byKey(d.asset_by_type, 'deviceType'), [{ deviceType: 'network', count: 1 }, { deviceType: 'server', count: 1 }, { deviceType: 'workstation', count: 1 }])
    assert.deepEqual(byKey(d.event_by_type, 'eventType'), [{ eventType: 'cve_detected', count: 2 }, { eventType: 'exposure', count: 1 }, { eventType: 'new_device', count: 2 }])
    assert.deepEqual(byKey(d.cti_summary, 'source'), [{ source: 'MyCERT', count: 2 }, { source: 'ThreatFox', count: 1 }])
    assert.deepEqual(d.open_advisories.map((a: any) => [a.advisoryId, a.summary, a.recommendedAction, a.status]),
      [[s.adv2, 'Close RDP', 'do Close RDP', 'in_progress'], [s.adv1, 'Patch openssl', 'do Patch openssl', 'open']], 'newest first; the resolved one is not live')
    assert.deepEqual(d.top_assets, [
      { hostname: 'srv-1', ipAddress: '10.0.0.1', deviceType: 'server', criticalityScore: 9, isInternetFacing: true, owner: 'ann' },
      { hostname: 'pc-1', ipAddress: '10.0.0.2', deviceType: 'workstation', criticalityScore: 5, isInternetFacing: false, owner: null },
      { hostname: 'sw-1', ipAddress: null, deviceType: 'network', criticalityScore: 3, isInternetFacing: false, owner: null },
    ])
    // Postgres sorts NULL first in DESC: the alert with no risk score comes before the 9.50 one
    assert.deepEqual(d.top_cves.map((c: any) => [c.eventId, c.compositeRiskScore]), [[s.ev4, null], [s.ev1, '9.50']])
    assert.equal(d.top_cves[1].timestamp instanceof Date, true)
    assert.deepEqual(d.last_scan && [d.last_scan.scanType, d.last_scan.hostsDiscovered], ['active', 7])
    assert.equal(d.last_scan.startedAt instanceof Date, true)
    assert.equal(d.week_over_week, null)
    assert.match(d.generated_at, /^\d{4}-\d{2}-\d{2}T/)
    assert.equal(d.fix_time.min_resolved, 10)
    assert.equal(d.rmit_org.framework, 'rmit')
    assert.equal(d.pdpa_org.framework, 'pdpa')
    assert.equal(d.fix_time.overdue.count, 1)
    assert.ok(d.security_baseline)

    // the storyline, to the letter
    const cov = (await coverageFindings(s.t.db, s.tenantId)) as any
    const due = (first: Date, hours: number, status: string) => dueLabel(new Date(first.getTime() + hours * HOUR), status, new Date(), 'en')
    const dueAt = (first: Date, hours: number) => new Date(first.getTime() + hours * HOUR).toISOString()
    const st = d.story
    assert.deepEqual(st.verdict, {
      level: 'critical',
      headline: T.headline.critical([T.headline.kev(1), T.headline.exposed(1)], 1, 1, 1),
      blind_spot: T.blindSpot(2, 3),
    })
    assert.deepEqual(st.risk, { critical: 1, high: 1, medium: 1, low: 1, kev: 1, threat_intel: 0, exploited_or_intel: 1, exposed_assets: 1, affected_assets: 1, unassigned_critical: 1 })
    assert.deepEqual(st.actions, [
      { rank: 1, asset: 'srv-1', ip: '10.0.0.1', action: T.upgrade('openssl 3.0.1', '3.0.9', 2), why: [T.why.kev, T.why.internet, T.why.critical(9)], severity: 'critical',
        due: due(s.first.ev1, 168, 'on_track'), due_at: dueAt(s.first.ev1, 168), due_status: 'on_track', tier: 2, owner: 'ann', assigned: false },
      { rank: 2, asset: 'srv-1', ip: '10.0.0.1', action: T.exposure('RDP exposed', 3389, 'Close it'), why: [T.why.internet, T.why.critical(9)], severity: 'high',
        due: due(s.first.ev2, 720, 'on_track'), due_at: dueAt(s.first.ev2, 720), due_status: 'on_track', tier: 3, owner: 'ann', assigned: false },
      { rank: 3, asset: 'pc-1', ip: '10.0.0.2', action: T.upgrade('zlib 1.2.11', '1.2.12', 1), why: [T.why.severity('medium')], severity: 'medium',
        due: due(s.first.ev4, 2160, 'on_track'), due_at: dueAt(s.first.ev4, 2160), due_status: 'on_track', tier: 3, owner: null, assigned: false },
      { rank: 4, asset: 'pc-1', ip: '10.0.0.2', action: T.newDevice, why: [T.why.severity('low')], severity: 'low',
        due: T.overdue(3), due_at: dueAt(s.first.ev3, 168), due_status: 'overdue', tier: 4, owner: null, assigned: false },
    ])
    assert.deepEqual(st.hotspots, [
      { asset: 'srv-1', ip: '10.0.0.1', device_type: 'server', owner: 'ann', internet_facing: true, criticality: 9, critical: 1, high: 1, total: 2, kev: 1, cve_checked: true },
      { asset: 'pc-1', ip: '10.0.0.2', device_type: 'workstation', owner: null, internet_facing: false, criticality: 5, critical: 0, high: 0, total: 2, kev: 0, cve_checked: false },
    ])
    assert.deepEqual(st.changes, { opened: 5, closed: 1, new_devices: 2, new_ports: 0, new_critical: 1 })
    assert.deepEqual(st.progress, {
      open: 1, acknowledged: 0, in_progress: 1, resolved_in_period: 1, sla_total: 1, unassigned_critical: 1,
      sla_breaches: [{ summary: `${T.newDevice} (pc-1)`, age_days: 3, assigned: false }],
    })
    assert.deepEqual(st.coverage, { total: 3, cve_checked: 1, with_agent: 1, not_seen_recently: cov.counts.not_seen, no_owner: cov.counts.no_owner,
      findings: cov.counts, confirmed: cov.confirmed, register_connected: cov.register_connected })
    assert.equal(st.period_days, 30)
    for (const k of ['critical', 'kev', 'exposed_assets']) assert.equal(typeof st.risk[k], 'number', k)
    assert.equal(typeof st.coverage.total, 'number')
    assert.equal(typeof st.hotspots[0].total, 'number')
  } finally { s.t.close() }
})

test('report data: weekly with recorded weeks, the platform view, a tenant with nothing, and every report type', async () => {
  const s = await seedReport()
  try {
    const m = (open: number) => ({ assets_total: 3, assets_added: 0, assets_removed: 0, open_end: open, open_by_tier: { 1: 0, 2: 0, 3: open, 4: 0 },
      open_by_severity: { critical: 0, high: open, medium: 0, low: 0 }, open_by_type: {}, overdue_end: 0, new: 0, resolved: 0, closed_other: 0,
      median_resolve_hours: null, on_time: 0, on_time_pct: null, kev_open_end: 0, sightings_new: 0, posture_score: 80 })
    await s.t.db.insert(weeklySnapshots).values([
      { tenantId: s.tenantId, weekStart: '2026-11-09', metrics: m(6), backfilled: true }, { tenantId: s.tenantId, weekStart: '2026-11-16', metrics: m(4), backfilled: false },
    ] as never)
    const w: any = await buildReportData(s.t.db, s.tenantId, 'weekly', null)
    assert.equal(w.week_over_week.week_start, '2026-11-16')
    assert.equal(w.week_over_week.iso_week, '2026-W47')
    assert.equal(w.week_over_week.backfilled, false)
    assert.ok(Array.isArray(w.week_over_week.vs_last_week))
    assert.equal(w.rmit_org, null)
    // the platform view counts every tenant, and uses the platform snapshot (tenant_id null)
    const all: any = await buildReportData(s.t.db, undefined, 'executive', null)
    assert.equal(all.total_assets, 4)
    assert.equal(all.posture_score, 5)
    assert.equal(all.critical_events, 2)
    // a tenant with no snapshot is computed live, with 100 when nothing is wrong
    const empty = await seedTenant(s.t.db)
    const e: any = await buildReportData(s.t.db, empty, 'executive', null, 'ms')
    assert.deepEqual([e.posture_score, e.total_assets, e.score_trend, e.last_scan, e.language], [100, 0, null, null, 'ms'])
    assert.equal(e.story.verdict.level, 'stable')
    assert.deepEqual(e.story.actions, [])
    const story = await buildReportStory(s.t.db, s.tenantId, 'weekly')
    assert.equal(story.period_days, 7)
  } finally { s.t.close() }
})

test('a report for a large tenant stays within D1 limits (3000 assets, 6000 alerts, 600 advisories)', async () => {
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
    t.stats.statements = 0
    const d: any = await buildReportData(t.db, tenantId, 'monthly', null)
    assert.equal(d.total_assets, 3000)
    assert.equal(d.story.actions.length, 8)
    assert.equal(d.open_advisories.length, 15)
    assert.equal(d.top_cves.length, 8)
    assert.ok(t.stats.statements < 120, `a report is ${t.stats.statements} statements`)
  } finally { t.close() }
})
