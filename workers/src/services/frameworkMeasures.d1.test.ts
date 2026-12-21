// services/frameworkMeasures.ts on D1. Postgres original (364f9c0): count(*)::int, jsonb_array_elements, `c->>'id' like '%.os_supported'`,
// btrim, LEFT JOIN LATERAL for the newest SBOM job, `->'ports'` (a value, where D1 gives JSON text), now().
// Expected values are counted by hand from the seed.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { agents, breachRegister, sboms, scanResults } from '../db/schema.d1'
import { clearFrameworkCache, frameworkMeasures, gather } from './frameworkMeasures'
import { LAST_INGEST_KEY, ACTIVE_FEEDS } from './cti'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const ago = (ms: number) => new Date(Date.now() - ms)

async function seedMeasures() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const baseline = { os: 'windows', assessed: true, percent: 66.7, passed: 2, judged: 3,
    checks: [{ id: 'win.os_supported', state: 'fail' }, { id: 'win.firewall', state: 'pass' }, { id: 'win.disk', state: 'pass' }] }
  const C1 = await seedAsset(t.db, { tenantId, hostname: 'srv-a', deviceType: 'server', inMyAssets: true, owner: 'ann', endpointInventory: { baseline: { removable_media: { deny_all: true } } },
    securityBaseline: baseline, securityBaselinePercent: '66.7', lastScanned: ago(DAY) } as never)
  const C2 = await seedAsset(t.db, { tenantId, hostname: 'pc-b', deviceType: 'workstation', inMyAssets: true, owner: '   ', endpointInventory: {}, personalData: 'personal',
    securityBaselinePercent: '94.9', lastScanned: ago(40 * DAY) } as never)
  const C3 = await seedAsset(t.db, { tenantId, hostname: 'sw-c', deviceType: 'network', personalData: 'sensitive', securityBaselinePercent: '95.0', isInternetFacing: true, lastScanned: ago(DAY) } as never)
  await seedAsset(t.db, { tenantId, hostname: 'old', deviceType: 'server', personalData: 'personal', lifecycle: 'retired', lifecycleAt: ago(10 * DAY), lastScanned: ago(DAY) } as never)
  const C5 = await seedAsset(t.db, { tenantId, hostname: 'pc-e', deviceType: 'workstation', osInfo: { ports: [3306, '445/tcp'] } } as never)
  await seedAsset(t.db, { tenantId: other, hostname: 'x', deviceType: 'server', personalData: 'personal' } as never)

  const ev = (assetId: string, over: Record<string, unknown>) => seedEvent(t.db, { assetId, details: {}, ...over } as never)
  await ev(C2, { eventType: 'exposure', severity: 'critical', firstSeen: ago(DAY) })
  await ev(C2, { eventType: 'cve_detected', severity: 'high', details: { kev: true }, firstSeen: ago(DAY) })       // JSON true
  await ev(C2, { eventType: 'new_device', severity: 'low', firstSeen: ago(10 * DAY) })                              // past its 7 days
  const a4 = await ev(C3, { eventType: 'cti_match', severity: 'high', details: { match_kind: 'ioc' }, firstSeen: ago(2 * DAY) })   // tier 1, past 24 h
  await ev(C1, { eventType: 'cti_match', severity: 'high', details: { match_kind: 'ioc' } })                                      // tier 1, due in 24 h
  // 8 fixed in the last 30 days: 3 within their due date (7 days), 5 not
  for (let i = 0; i < 3; i++) await ev(C5, { eventType: 'new_device', severity: 'low', status: 'resolved', firstSeen: ago(2 * DAY), resolvedAt: ago(DAY) })
  for (let i = 0; i < 5; i++) await ev(C5, { eventType: 'new_device', severity: 'low', status: 'resolved', firstSeen: ago(20 * DAY), resolvedAt: ago(DAY) })

  await t.db.insert(breachRegister).values([
    { tenantId, eventId: a4, title: 'b1', awareAt: ago(5 * DAY) }, { tenantId, title: 'b2', awareAt: ago(DAY), commissionerNotifiedAt: ago(HOUR) }, { tenantId: other, title: 'x', awareAt: ago(DAY) },
  ] as never)
  await t.db.insert(agents).values({ tenantId, name: 'agent', apiKeyHash: 'x', hostAssetId: C1, kind: 'host' } as never)
  await t.db.insert(sboms).values({ assetId: C2 } as never)
  // C1: an older running job and a newer failed one (the newest decides); C2: a failed job older than its SBOM
  await t.db.insert(scanResults).values([
    { tenantId, scanType: 'sbom', subnet: C1, status: 'running', startedAt: ago(2 * DAY) }, { tenantId, scanType: 'sbom', subnet: C1, status: 'failed', startedAt: ago(HOUR) },
    { tenantId, scanType: 'sbom', subnet: C2, status: 'failed', startedAt: ago(3 * DAY) },
  ] as never)
  return { t, env, tenantId, other, C1, C2, C3, C5 }
}

test('framework measures percentages equal Postgres rounding (round half away from zero, 1 decimal)', async () => {
  const s = await seedMeasures()
  try {
    const m = await gather(null, s.t.db, s.tenantId, new Date())
    // baseline: 2 of 3 checks pass: 66.6 (the share is cut to one decimal, not rounded up to 66.7)
    assert.equal(m.baseline.percent, 66.6)
    assert.deepEqual([m.baseline.assessed, m.baseline.at_target, m.baseline.target], [1, 0, 95])
    // fixed within target: 3 of 8 = 37.5 %, half away from zero -> 38
    assert.deepEqual([m.fix.on_time_resolved, m.fix.on_time_pct], [8, 38])
    // a marked system is below target at 94.9 but not at 95.0
    assert.equal(m.pdpa.marked_assessed, 2)
    assert.equal(m.pdpa.marked_below_target, 1)
    for (const v of [m.baseline.percent, m.fix.on_time_pct, m.pdpa.marked_below_target]) assert.equal(typeof v, 'number')
  } finally { s.t.close() }
})

test('framework measures equal the counts of the seed, as numbers', async () => {
  const s = await seedMeasures()
  try {
    // the Monthly report's listing (KV) and the last feed run
    await s.env.KV_CACHE.put('report:report_monthly_1', JSON.stringify({ tenant_id: s.tenantId, status: 'completed', created_at: '2026-11-01T00:00:00.000Z' }))
    await s.env.KV_CACHE.put('report:report_monthly_2', JSON.stringify({ tenant_id: s.tenantId, status: 'completed', created_at: '2026-12-01T00:00:00.000Z' }))
    await s.env.KV_CACHE.put('report:report_monthly_3', JSON.stringify({ tenant_id: s.other, status: 'completed', created_at: '2026-12-09T00:00:00.000Z' }))
    await s.env.KV_CACHE.put(LAST_INGEST_KEY, JSON.stringify({ feeds: { [ACTIVE_FEEDS[0]!]: { ok: true, last_ok_at: '2026-12-01T00:00:00.000Z' } } }))
    const now = new Date()
    const m = await gather(s.env.KV_CACHE as never, s.t.db, s.tenantId, now)
    // C4 is retired: the asset counts leave it
    // neither asset in My Assets has an importance level set by a person (ISO A.5.12)
    assert.deepEqual(m.assets, { total: 4, computers: 3, computers_with_agent: 2, my_assets: 2, my_assets_no_owner: 1, my_assets_importance_auto: 2 })
    assert.equal(m.new_devices_open, 1)
    assert.deepEqual(m.vulns, { open_cve_alerts: 1, exploited_open: 1, unsupported_os: 1 })
    assert.equal(m.sources.retired_active, 1, 'the retired asset seen since it was marked')
    assert.deepEqual(m.fix.overdue, 2)
    assert.deepEqual(m.fix.due_7d, 1)
    assert.equal(m.pdpa.marked, 2)
    assert.equal(m.pdpa.sensitive, 1)
    assert.equal(m.pdpa.suggested, 1, 'the unmarked PC that runs a database (os_info.ports is a JSON list of numbers and strings)')
    assert.equal(m.pdpa.marked_exploited, 1)
    assert.equal(m.pdpa.marked_critical, 1)
    assert.equal(m.pdpa.marked_overdue, 2)
    assert.equal(m.pdpa.marked_internet_facing, 1)
    assert.equal(m.pdpa.marked_exposure_alerts, 1)
    assert.equal(m.pdpa.marked_retired_active, 1)
    assert.equal(m.pdpa.marked_unseen_30d, 1)
    assert.deepEqual([m.pdpa.compromise_open, m.pdpa.compromise_on_marked, m.pdpa.compromise_unassessed], [2, 1, 1])
    assert.equal(m.pdpa.breaches, 2)
    assert.equal(typeof m.pdpa.breaches_open, 'number')
    assert.equal(m.pdpa.dpo, null)
    // USB: C1 blocks removable media; C2 has an inventory without facts; C3 is not a computer
    assert.deepEqual(m.pdpa.removable, { computers: 2, blocked: 1, read_only: 0, encryption_required: 0, allowed: 0, unknown: 1 })
    // SBOM: two computers (C1 by its agent, C2 by its SBOM); C1's newest job failed, C2's SBOM is newer than its failed job
    assert.deepEqual(m.sbom, { computers: 2, current: 1 })
    assert.equal(m.sightings.host_agents, 1)
    assert.equal(m.monthly_report.last_at, '2026-12-01T00:00:00.000Z', 'the tenant newest completed monthly report')
    assert.equal(m.feeds[0]!.ok, true)
    assert.deepEqual(m.networks.active, 0)
    for (const v of Object.values(m.assets)) assert.equal(typeof v, 'number')

    // cached for five minutes per tenant, and cleared by clearFrameworkCache
    const a = await frameworkMeasures(null, s.t.db, s.tenantId, now)
    s.t.stats.statements = 0
    assert.equal(await frameworkMeasures(null, s.t.db, s.tenantId, now), a)
    assert.equal(s.t.stats.statements, 0)
    clearFrameworkCache(s.tenantId)
    assert.notEqual(await frameworkMeasures(null, s.t.db, s.tenantId, now), a)
    // the platform view (no tenant) counts every tenant
    clearFrameworkCache()
    const all = await frameworkMeasures(null, s.t.db, undefined, now)
    assert.equal(all.assets.total, 5)
  } finally { s.t.close() }
})

test('the assistant\'s quick read: feeds from KV, the automatic Monthly report by name, never "no report" when it found none', async () => {
  const s = await seedMeasures()
  try {
    const now = new Date('2026-12-21T04:00:00Z')
    await s.env.KV_CACHE.put(LAST_INGEST_KEY, JSON.stringify({ feeds: { [ACTIVE_FEEDS[0]!]: { ok: true, last_ok_at: '2026-12-20T22:00:00.000Z' } } }))
    // a report made by hand only: the quick read does not see it, so it is "not checked", not "missing"
    await s.env.KV_CACHE.put('report:report_monthly_1', JSON.stringify({ tenant_id: s.tenantId, status: 'completed', created_at: '2026-12-05T00:00:00.000Z' }))
    const manual = await gather(s.env.KV_CACHE as never, s.t.db, s.tenantId, now, { monthlyReport: 'quick' })
    assert.equal(manual.feeds[0]!.ok, true)
    assert.deepEqual(manual.monthly_report, { last_at: null, checked: false })
    // the run of 1 December (it reports November) and of 1 November; another tenant's is not counted
    await s.env.KV_CACHE.put(`report:report_monthly_2026-11_${s.tenantId.slice(0, 8)}.pdf`, JSON.stringify({ tenant_id: s.tenantId, status: 'completed', created_at: '2026-12-01T00:00:00.000Z' }))
    await s.env.KV_CACHE.put(`report:report_monthly_2026-10_${s.tenantId.slice(0, 8)}.pdf`, JSON.stringify({ tenant_id: s.tenantId, status: 'completed', created_at: '2026-11-01T00:00:00.000Z' }))
    const quick = await gather(s.env.KV_CACHE as never, s.t.db, s.tenantId, now, { monthlyReport: 'quick' })
    assert.deepEqual(quick.monthly_report, { last_at: '2026-12-01T00:00:00.000Z', checked: true })
    // without KV nothing was checked
    assert.equal((await gather(null, s.t.db, s.tenantId, now)).monthly_report.checked, false)
  } finally { s.t.close() }
})

test('framework measures for a large tenant stay within D1 limits and a statement budget (3000 assets, 6000 alerts, 5000 scan records)', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    t.raw.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000)
      INSERT INTO assets (asset_id, tenant_id, hostname, device_type, in_my_assets, personal_data, os_info, security_baseline_percent)
      SELECT 'a-' || i, '${tenantId}', 'h' || i, CASE i % 3 WHEN 0 THEN 'server' WHEN 1 THEN 'workstation' ELSE 'network' END, i % 2,
             CASE i % 5 WHEN 0 THEN 'personal' END, json_object('ports', json_array(22, 3306)), 90 + (i % 10) FROM n`)
    t.raw.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6000)
      INSERT INTO events (asset_id, event_type, severity, details)
      SELECT 'a-' || (1 + i % 3000), CASE i % 3 WHEN 0 THEN 'cve_detected' WHEN 1 THEN 'cti_match' ELSE 'new_device' END, 'high', json_object('kev', json('true'), 'match_kind', 'ioc') FROM n`)
    t.raw.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
      INSERT INTO scan_results (tenant_id, scan_type, subnet, status) SELECT '${tenantId}', 'active', '10.' || (i % 250) || '.0.0/24', 'completed' FROM n`)
    t.stats.statements = 0
    const m = await gather(null, t.db, tenantId, new Date())
    assert.equal(m.assets.total, 3000)
    assert.equal(m.pdpa.marked, 600)
    assert.equal(m.vulns.exploited_open, 6000)
    assert.ok(t.stats.statements < 60, `a Frameworks page load is ${t.stats.statements} statements`)
  } finally { t.close() }
})
