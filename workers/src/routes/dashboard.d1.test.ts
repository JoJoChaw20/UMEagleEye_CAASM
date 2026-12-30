// routes/dashboard.ts (GET /summary) on D1. Postgres original (364f9c0): count(*)::int, count(*) FILTER, ::float / ::int casts on
// details->>'x', jsonb_typeof / jsonb_array_length, array_agg (distinct), array_remove, count(distinct (a, b, c)), ln(), now(),
// ANY(array_agg(...)), db.execute for public addresses. Expected values are counted by hand from the seed.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { advisories, agents, cveFindings, publicAddresses, sboms, scanResults } from '../db/schema.d1'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const ago = (ms: number) => new Date(Date.now() - ms)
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
  const get = (h = headers, q = '') => callApi(env, 'GET', `/api/v1/dashboard/summary${q}`, { headers: h })
  return { t, env, tenantId, other, headers, saHeaders, get }
}

async function seedDashboard(w: Awaited<ReturnType<typeof world>>) {
  const { t, tenantId, other } = w
  const A1 = await seedAsset(t.db, { tenantId, hostname: 'web-01', ipAddress: '10.0.0.5', deviceType: 'server', criticalityScore: 9, isInternetFacing: true, owner: 'bob', hardwareVendor: 'Dell',
    source: 'scan_active', osInfo: { name: 'Ubuntu 22', ports: [21, 445] }, lastScanned: ago(DAY), createdAt: ago(30 * DAY) } as never)
  const A2 = await seedAsset(t.db, { tenantId, hostname: 'pc-02', ipAddress: '10.0.0.6', deviceType: 'workstation', criticalityScore: 5, hardwareVendor: 'HP',
    source: 'agent', inMyAssets: true, osInfo: { name: 'Ubuntu 22' }, lastScanned: ago(10 * DAY), createdAt: ago(30 * DAY) } as never)
  const A3 = await seedAsset(t.db, { tenantId, hostname: 'sw-01', ipAddress: '10.0.0.1', deviceType: 'network', criticalityScore: 3, hardwareVendor: 'Cisco',
    source: 'scan_passive', osInfo: { snmp_sysdescr: 'Cisco IOS', snmp_interfaces: [1, 2, 3] }, lastScanned: ago(HOUR), createdAt: ago(2 * DAY) } as never)
  await seedAsset(t.db, { tenantId, hostname: 'gone', deviceType: 'server', lifecycle: 'retired', inMyAssets: true, createdAt: ago(30 * DAY) } as never)
  const B1 = await seedAsset(t.db, { tenantId: other, hostname: 'other', deviceType: 'server', criticalityScore: 9, isInternetFacing: true })
  await t.db.insert(agents).values({ tenantId, name: 'agent-1', apiKeyHash: 'x', hostAssetId: A1, kind: 'host', lastHeartbeat: new Date() } as never)
  await t.db.insert(sboms).values({ assetId: A1 } as never)
  await t.db.insert(scanResults).values([
    { tenantId, scanType: 'active', subnet: '10.0.0.0/24', status: 'completed', hostsDiscovered: 3, startedAt: ago(2 * HOUR), completedAt: ago(HOUR) },
    { tenantId, scanType: 'passive', status: 'failed', failureReason: 'boom', startedAt: ago(HOUR) },
  ] as never)

  const ev = (assetId: string, over: Record<string, unknown>) => seedEvent(t.db, { assetId, details: {}, ...over } as never)
  const e1 = await ev(A1, { eventType: 'cve_detected', severity: 'critical', compositeRiskScore: '9.50', firstSeen: ago(DAY),
    details: { shape: 'package', package_name: 'openssl', package_version: '3.0.1', fix_to: '3.0.9', fixable_count: 2, cve_count: 3, kev: true, max_epss: 0.5 } })     // JSON true
  const e2 = await ev(A2, { eventType: 'cve_detected', severity: 'medium', firstSeen: ago(3 * DAY),
    details: { package_name: 'zlib', package_version: '1.2.11', fix_versions: ['1.2.12'], epss_score: 0.02 } })
  await ev(A1, { eventType: 'exposure', severity: 'high', firstSeen: ago(2 * DAY) })
  await ev(A2, { eventType: 'config_change', severity: 'low', firstSeen: ago(10 * DAY), details: { changed_attribute: 'hostname' } })      // past its 7 days
  await ev(A3, { eventType: 'new_device', severity: 'low' })
  await ev(B1, { eventType: 'exposure', severity: 'critical' })
  const f = (cve: string, over: Record<string, unknown>) => t.db.insert(cveFindings).values({ eventId: e1, assetId: A1, cveId: cve, packageName: 'openssl', packageVersion: '3.0.1', severity: 'high', ...over } as never)
  await f('CVE-1', { kev: true }); await f('CVE-2', {}); await f('CVE-3', { fixedAt: ago(DAY) }); await f('CVE-4', { kev: true, dismissed: true })
  await t.db.insert(advisories).values({ eventId: e1, summary: 's', recommendedAction: 'r'.repeat(300), status: 'open', createdAt: ago(4 * DAY) } as never)
  await t.db.insert(publicAddresses).values([
    { tenantId, ip: '1.1.1.1', status: 'ours', source: 'agent' },
    { tenantId, ip: '1.1.1.2', status: 'unconfirmed', source: 'agent', lastSeen: ago(DAY), blocklists: { listings: [{ list: 'x' }] } },
    { tenantId, ip: '1.1.1.3', status: 'unconfirmed', source: 'agent', lastSeen: ago(200 * DAY), blocklists: { listings: [{ list: 'x' }] } },
    { tenantId, ip: '1.1.1.4', status: 'not_ours', source: 'manual', blocklists: { listings: [{ list: 'x' }] } },
  ] as never)
  return { A1, A2, A3, e1, e2 }
}

test('dashboard summary numbers equal hand-counted seed data, as numbers', async () => {
  const w = await world()
  try {
    const s = await seedDashboard(w)
    const res = await w.get()
    assert.equal(res.status, 200)
    const b = await json(res)
    assert.deepEqual(b.overview, {
      known_assets: 3, my_assets: 1, discovered_assets: 2, new_assets_7d: 1, assets_without_owner: 2,
      urgent_issues: 1, urgent_issues_new_7d: 1, high_risk_exposure_assets: 1,
      kev_cves: 1, kev_assets: 1, exploited_alerts: 1, exploited_assets: 1, threat_intel_matches: 0, threat_intel_assets: 0, high_priority_fix_groups: 1,
    })
    for (const [k, v] of Object.entries(b.overview)) assert.equal(typeof v, 'number', k)
    assert.deepEqual(b.remediation, { by_status: { open: 1 }, unassigned: 1, sla_breaches: 1, advisories_open_over_72h: 1 })
    // the CVE backlog: 2 vulnerable packages; 2 distinct open CVEs (CVE-3 is fixed, CVE-4 dismissed); both have a fix
    assert.deepEqual(b.patch_backlog.by_severity, { critical: 1, high: 0, medium: 1, low: 0 })
    assert.deepEqual([b.patch_backlog.total, b.patch_backlog.cves, b.patch_backlog.fixable, b.patch_backlog.hosts], [2, 2, 2, 2])
    assert.deepEqual(b.patch_backlog.packages, [
      { package: 'openssl', alerts: 1, cves: 3, hosts: 1, critical: 1, high: 0, max_epss: 0.5, installed: ['3.0.1'], upgrade_to: '3.0.9' },
      { package: 'zlib', alerts: 1, cves: 1, hosts: 1, critical: 0, high: 0, max_epss: 0.02, installed: ['1.2.11'], upgrade_to: '1.2.12' },
    ])
    assert.equal(typeof b.patch_backlog.packages[0].max_epss, 'number')
    assert.deepEqual(b.concerns.map((c: any) => [c.id, c.count]), [['threat_intel', 0], ['exposed_services', 1], ['identity', 1], ['exploitable', 1], ['new_devices', 1]])
    assert.equal(b.concerns[3].examples[0].event_id, s.e1)
    assert.equal(typeof b.concerns[3].examples[0].details, 'object')
    // the priority queue: KEV alert first (tier 2), then the exposure and the zlib CVE (tier 3), then the rest
    assert.equal(b.priority_actions[0].event_id, s.e1)
    assert.equal(b.priority_actions.length, 5)
    const top = b.priority_actions[0]
    assert.deepEqual([typeof top.priority_score, top.priority_score], ['number', 3024.5])
    assert.equal(top.due_status, 'on_track')
    assert.match(top.due_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/)
    assert.equal(top.recommended_action.length, 280)
    assert.equal(top.advisory_assignee, null, 'its advisory is not assigned yet')
    // assigned on the Advisories page (the advisory only, not the alert): the dashboard shows it
    w.t.raw.prepare(`UPDATE advisories SET assigned_to = (SELECT user_id FROM users WHERE username = 'boss')`).run()
    const after = (await json(await w.get())).priority_actions[0]
    assert.deepEqual([after.event_id, after.assignee, after.advisory_assignee], [s.e1, null, 'boss'])
    assert.equal(top.risk_score, 9.5)
    assert.equal(top.asset.internet_facing, true)
    assert.deepEqual(top.details.kev, true)
    // assets at risk: the worst first
    assert.equal(b.risky_assets[0].asset_id, s.A1)
    assert.deepEqual([b.risky_assets[0].open, b.risky_assets[0].by_severity, b.risky_assets[0].non_cve], [2, { critical: 1, high: 1, medium: 0, low: 0 }, 1])
    assert.equal(typeof b.risky_assets[0].top_priority, 'number')
    // attack surface
    const as = b.attack_surface
    assert.deepEqual(as.risky_services.map((r: any) => [r.port, r.service, r.host_count, r.internet_facing]), [[21, 'FTP', 1, 1], [445, 'SMB', 1, 1]])
    assert.deepEqual([as.internet_facing_total, as.internet_facing_risky, as.internet_facing_inferred], [1, 1, 1])
    assert.deepEqual(as.internet_facing[0], { asset_id: s.A1, hostname: 'web-01', ip: '10.0.0.5', device_type: 'server', ports: [21, 445], confirmed: false, worst_open_severity: 'critical', open_alerts: 2 })
    assert.deepEqual(as.device_mix, { server: 1, workstation: 1, network: 1, iot: 0, mobile: 0, unknown: 0 })
    assert.deepEqual(as.top_os, [{ name: 'Ubuntu 22', count: 2 }])
    assert.deepEqual([as.network_devices_total, as.network_devices_unmanaged, as.network_devices[0].interfaces, as.network_devices[0].snmp_managed], [1, 0, 3, true])
    assert.deepEqual(as.public_addresses, { total: 3, ours: 1, unconfirmed: 1, listed: 1 })
    for (const v of Object.values(as.public_addresses)) assert.equal(typeof v, 'number')
    // hygiene
    const h = b.hygiene
    assert.deepEqual([h.new_devices_7d.count, h.unidentified.count, h.stale_assets.count, h.no_sbom.count, h.identity_changes_open], [1, 0, 1, 1, 1])
    assert.equal(h.stale_assets.items[0].hostname, 'pc-02')
    assert.equal(h.no_sbom.items[0].hostname, 'pc-02')
    // collection
    assert.deepEqual([b.collection.agents_total, b.collection.agents_online], [1, 1])
    assert.equal(b.collection.last_active_scan.hosts, 3)
    assert.equal(b.collection.recent_failures[0].reason, 'boom')
    assert.equal(typeof b.fix_time.open.count, 'number')
    assert.ok(b.security_baseline)
    // another tenant's alert is not counted; the superadmin sees both
    const all = await json(await w.get(w.saHeaders))
    assert.equal(all.overview.known_assets, 4)
    assert.equal((await json(await w.get(w.saHeaders, `?tenant_id=${w.other}`))).overview.known_assets, 1)
  } finally { w.t.close() }
})

test('GET /dashboard/tenants: one row per tenant, each equal to that tenant\'s own dashboard; superadmin only', async () => {
  const w = await world()
  try {
    await seedDashboard(w)
    const call = (h: Record<string, string>) => callApi(w.env, 'GET', '/api/v1/dashboard/tenants', { headers: h })
    assert.equal((await call(w.headers)).status, 403, 'a tenant user does not compare tenants')
    const res = await call(w.saHeaders)
    assert.equal(res.status, 200)
    const { items } = await json(res)
    // posture version 2: the other tenant 33 (exposure 0, on time 100, coverage 33), this one 44 (0, 99, 75: only pc-02 is in My Assets)
    assert.deepEqual(items.map((i: any) => i.tenant_id), [w.other, w.tenantId], 'worst posture first (33, then 44)')
    const [other, mine] = items
    // hand-counted: 3 in service (1 in My Assets, 1 critical asset), 5 open alerts (1 critical, 1 high), 1 agent online
    assert.deepEqual([mine.posture_score, mine.assets, mine.my_assets, mine.unreviewed_devices, mine.open_alerts, mine.open_critical, mine.open_high, mine.agents_total, mine.agents_online],
      [44, 3, 1, 2, 5, 1, 1, 1, 1])
    assert.deepEqual([other.posture_score, other.assets, other.my_assets, other.agents_total], [33, 1, 0, 0])
    for (const row of items) {
      for (const [k, v] of Object.entries(row)) if (!['tenant_id', 'name', 'is_active', 'monitoring'].includes(k)) assert.equal(typeof v, 'number', k)
      // the same figures as the tenant's own dashboard and posture card
      const q = `?tenant_id=${row.tenant_id}`
      const s = await json(await w.get(w.saHeaders, q))
      const p = await json(await callApi(w.env, 'GET', `/api/v1/posture/current${q}`, { headers: w.saHeaders }))
      assert.equal(row.posture_score, p.overall_score)
      assert.equal(row.critical_threats, s.overview.urgent_issues)
      assert.equal(row.overdue_fixes, s.fix_time.overdue_fixes.count)
      assert.equal(row.unreviewed_devices, s.overview.discovered_assets)
      assert.equal(row.my_assets, s.overview.my_assets)
      assert.equal(row.untyped_devices, s.attack_surface.device_mix.unknown)
      assert.equal(row.open_alerts, s.fix_time.open.count)
      assert.deepEqual([row.agents_total, row.agents_online], [s.collection.agents_total, s.collection.agents_online])
      assert.deepEqual([row.monitoring.agents_late, row.monitoring.agents_offline], [s.collection.agents_degraded, s.collection.agents_offline])
    }
    // the seed's tenant: agent online; its passive scan failed with none completed after it, so monitoring is interrupted
    assert.deepEqual(mine.monitoring, { monitored: true, interrupted: true, agents_late: 0, agents_offline: 0, failed_active: null,
      failed_passive: { subnet: null, reason: 'boom', started_at: mine.monitoring.failed_passive?.started_at } })
    assert.match(mine.monitoring.failed_passive.started_at, /^\d{4}-\d{2}-\d{2}T/)
    // the other tenant has no agent and no scan: not monitored, so not counted as interrupted
    assert.deepEqual([other.monitoring.monitored, other.monitoring.interrupted], [false, false])
  } finally { w.t.close() }
})

test('dashboard summary of an empty tenant has zeros, empty lists and no null counts', async () => {
  const w = await world()
  try {
    const b = await json(await w.get())
    assert.deepEqual(Object.values(b.overview), Array(15).fill(0))
    assert.deepEqual(b.patch_backlog.packages, [])
    assert.deepEqual(b.priority_actions, [])
    assert.deepEqual(b.attack_surface.public_addresses, { total: 0, ours: 0, unconfirmed: 0, listed: 0 })
    assert.deepEqual(b.remediation, { by_status: {}, unassigned: 0, sla_breaches: 0, advisories_open_over_72h: 0 })
  } finally { w.t.close() }
})

test('dashboard summary for a large tenant stays within D1 limits (3000 assets, 6000 alerts)', async () => {
  const w = await world()
  try {
    const { t, tenantId } = w
    t.raw.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000)
      INSERT INTO assets (asset_id, tenant_id, hostname, device_type, criticality_score, is_internet_facing, os_info, source)
      SELECT 'a-' || i, '${tenantId}', 'h' || i, CASE i % 3 WHEN 0 THEN 'server' WHEN 1 THEN 'workstation' ELSE 'network' END, 1 + i % 10, i % 7 = 0,
             json_object('ports', json_array(21, 445, 80), 'name', 'os' || (i % 9)), 'agent' FROM n`)
    t.raw.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6000)
      INSERT INTO events (asset_id, event_type, severity, details)
      SELECT 'a-' || (1 + i % 3000), CASE i % 4 WHEN 0 THEN 'cve_detected' WHEN 1 THEN 'exposure' WHEN 2 THEN 'new_device' ELSE 'cti_match' END,
        CASE i % 4 WHEN 0 THEN 'critical' ELSE 'high' END,
        CASE WHEN i % 4 = 0 THEN json_object('shape', 'package', 'package_name', 'p' || (i % 80), 'package_version', '1.' || (i % 5), 'fix_to', '2.0', 'fixable_count', 1, 'cve_count', 2, 'kev', json('true')) ELSE '{}' END FROM n`)
    t.stats.statements = 0
    const res = await w.get()
    assert.equal(res.status, 200)
    const b = await json(res)
    assert.equal(b.overview.known_assets, 3000)
    assert.equal(b.patch_backlog.total, 1500)
    assert.equal(b.patch_backlog.packages.length, 6)
    assert.equal(b.priority_actions.length, 30)
    assert.equal(b.risky_assets.length, 6)
    assert.ok(t.stats.statements < 80, `a dashboard load is ${t.stats.statements} statements`)
  } finally { w.t.close() }
})

test('dashboard summary survives a CVE alert with an empty fix_versions array and offers no upgrade target for it', async () => {
  const w = await world()
  try {
    const a = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'nofix-01', deviceType: 'server', criticalityScore: 5 } as never)
    await seedEvent(w.t.db, { assetId: a, eventType: 'cve_detected', severity: 'high', firstSeen: ago(DAY),
      details: { package_name: 'libfoo', package_version: '1.0', fix_versions: [] } } as never)
    await seedEvent(w.t.db, { assetId: a, eventType: 'cve_detected', severity: 'low', firstSeen: ago(DAY),
      details: { package_name: 'libbar', package_version: '2.0', fix_versions: ['2.1', '2.2'] } } as never)
    const res = await w.get()
    assert.equal(res.status, 200)
    const b = await json(res)
    const byPkg = Object.fromEntries(b.patch_backlog.packages.map((p: any) => [p.package, p]))
    assert.equal(byPkg.libfoo.upgrade_to, null)
    assert.equal(byPkg.libbar.upgrade_to, '2.2')
  } finally { w.t.close?.() }
})
