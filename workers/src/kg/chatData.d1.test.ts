// The chatbot's data tools and the MCP tools on D1: get_section, list_integration, get_overview, the MCP tools, the advisory chat
// context. Postgres originals (before the D1 port): count(*)::int / count(*) FILTER / now() in overview.ts, db.execute and ::text in
// sections.ts, ILIKE / ->> / @> ::jsonb in integrationLookup.ts and mcp/tools.ts. Expected values are counted by hand from the seed.
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import {
  advisories, agents, ctiIndicators, cveFindings, integrations, publicAddresses, scanResults, sourceRecords, tenants, weeklySnapshots,
  breachRegister,
} from '../db/schema.d1'
import { eq } from 'drizzle-orm'
import { PRESETS } from '../lib/actions'
import { sealSecret } from '../lib/secretBox'
import { loadOverview, OVERVIEW_SUBREQUESTS } from './overview'
import { frameworksRunner, loadFrameworksForChat, sectionCost, sectionsRunner, SECTION_SUBREQUESTS } from './sections'
import { integrationListRunner } from './integrationList'
import { integrationRunner } from './integrationLookup'
import { fetchAdvisoryRows, loadAdvisoryContext } from './advisoryContext'
import { overviewRunner, intelRunner } from './intelRunner'
import { TOOLS, type ToolContext, type ToolDef, type ToolUser, runTool } from '../mcp/tools'

before(() => { mock.method(console, 'error', () => {}); mock.method(console, 'log', () => {}) })
after(() => { mock.restoreAll() })

const HOUR = 3_600_000
const DAY = 24 * HOUR
const ago = (ms: number) => new Date(Date.now() - ms)
const ALL_ACTIONS = [...new Set(PRESETS.flatMap(p => p.actions))]
const KEY = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)))
const SECRET = 'sekret-token-do-not-print'
const SETTINGS_URL = 'https://snipe.do-not-print.example.com'

async function world() {
  const t = testDb()
  const env = testEnv(t, { INTEGRATION_KEY: KEY })
  const A = await seedTenant(t.db)
  const B = await seedTenant(t.db)
  await t.db.update(tenants).set({ slaPolicy: { critical: 48, bogus: 5 } }).where(eq(tenants.tenantId, A))

  const web = await seedAsset(t.db, { tenantId: A, hostname: 'web-01', ipAddress: '10.0.0.5', deviceType: 'server', criticalityScore: 9, isInternetFacing: true, lastScanned: ago(DAY) } as never)
  const pc = await seedAsset(t.db, { tenantId: A, hostname: 'PC_02', ipAddress: '10.0.0.6', deviceType: 'workstation', criticalityScore: 5, lastScanned: ago(2 * DAY) } as never)
  const sw = await seedAsset(t.db, { tenantId: A, hostname: 'sw-01', ipAddress: '10.0.0.1', deviceType: 'network', criticalityScore: 3, internetFacingOverride: true } as never)
  await seedAsset(t.db, { tenantId: A, hostname: 'gone', deviceType: 'server', lifecycle: 'retired' } as never)
  const other = await seedAsset(t.db, { tenantId: B, hostname: 'web-b', deviceType: 'server', criticalityScore: 9, isInternetFacing: true } as never)

  const ev = (assetId: string, over: Record<string, unknown>) => seedEvent(t.db, { assetId, details: {}, ...over } as never)
  const e1 = await ev(web, { eventType: 'cve_detected', severity: 'critical', firstSeen: ago(40 * DAY),
    details: { package_name: 'openssl', package_version: '3.0.1', cve_count: 3, kev_count: 1, kev: true, fix_to: '3.0.9', cve_id: 'CVE-2024-0001' } })
  const e2 = await ev(pc, { eventType: 'cti_match', severity: 'critical', firstSeen: ago(2 * DAY),
    details: { match_kind: 'ioc', indicator_value: 'bad.example', matched_on: 'dns' } })
  await ev(sw, { eventType: 'port_opened', severity: 'medium', firstSeen: ago(HOUR), details: { port: 8080, service: 'http-alt' } })
  await ev(pc, { eventType: 'cve_detected', severity: 'high', status: 'resolved', firstSeen: ago(5 * DAY), details: { cve_id: 'CVE-2024-0002' } })
  const eB = await ev(other, { eventType: 'cve_detected', severity: 'critical', firstSeen: ago(DAY), details: { cve_id: 'CVE-2024-0001' } })

  const adv1 = (await t.db.insert(advisories).values({ eventId: e1, summary: 'Patch openssl', recommendedAction: 'apt upgrade openssl', status: 'open',
    content: { summary: 'Upgrade openssl now', steps: [{ id: 's1', text: 'Run apt upgrade', kind: 'command' }] } } as never).returning())[0]!
  await t.db.insert(advisories).values({ eventId: e2, summary: 'Block the domain', recommendedAction: 'block it', status: 'resolved' } as never)
  const advB = (await t.db.insert(advisories).values({ eventId: eB, summary: 'Other tenant advisory', recommendedAction: 'x', status: 'open' } as never).returning())[0]!
  await t.db.insert(cveFindings).values([
    { eventId: e1, assetId: web, cveId: 'CVE-2024-0001', packageName: 'openssl', packageVersion: '3.0.1', severity: 'critical', cvss: '9.8', epss: '0.97530', kev: true, fixVersions: ['3.0.9', '3.0.10'], description: 'Heap overflow' },
    { eventId: e1, assetId: web, cveId: 'CVE-2024-0003', packageName: 'openssl', packageVersion: '3.0.1', severity: 'high', cvss: '7.5', fixVersions: [], description: 'No fix yet' },
    { eventId: e1, assetId: web, cveId: 'CVE-2024-0004', packageName: 'openssl', packageVersion: '3.0.1', severity: 'low', cvss: '3.1', fixVersions: ['1'], description: 'Dismissed', dismissed: true },
  ] as never)

  await t.db.insert(agents).values([
    { tenantId: A, name: 'agent-1', apiKeyHash: 'x', hostAssetId: web, kind: 'host', lastHeartbeat: new Date() },
    { tenantId: A, name: 'agent-2', apiKeyHash: 'x', kind: 'host', lastHeartbeat: ago(10 * DAY) },
    { tenantId: A, name: 'agent-old', apiKeyHash: 'x', kind: 'host', retiredAt: ago(DAY) },
  ] as never)
  await t.db.insert(scanResults).values([
    { tenantId: A, status: 'completed', startedAt: ago(2 * HOUR), completedAt: ago(HOUR) },
    { tenantId: A, status: 'failed', startedAt: ago(HOUR) },
    { tenantId: A, status: 'running', startedAt: ago(HOUR) },
    { tenantId: A, status: 'completed', startedAt: ago(20 * DAY), completedAt: ago(20 * DAY) },
  ] as never)
  await t.db.insert(weeklySnapshots).values([
    { tenantId: A, weekStart: '2026-11-30', metrics: { posture_score: 80, assets_total: 4, open_end: 3, overdue_end: 1, new: 2, resolved: 1, on_time_pct: 90, kev_open_end: 1 }, backfilled: false },
    { tenantId: A, weekStart: '2026-12-07', metrics: { posture_score: 71, assets_total: 5 }, backfilled: true },
    { tenantId: B, weekStart: '2026-12-07', metrics: { posture_score: 1 }, backfilled: false },
  ] as never)
  await t.db.insert(ctiIndicators).values([
    { indicatorType: 'domain', value: 'evil.example', source: 'MyCERT', malwareFamily: 'Emotet', confidenceScore: '0.80' },
    { indicatorType: 'ip', value: '203.0.113.9', source: 'OTX', tenantId: A },
    { indicatorType: 'domain', value: 'b-only.example', source: 'OTX', tenantId: B },
    { indicatorType: 'cve', value: 'CVE-2024-0001', source: 'CISA KEV' },
  ] as never)
  await t.db.insert(publicAddresses).values([
    { tenantId: A, ip: '198.51.100.1', status: 'ours', source: 'manual' },
    { tenantId: A, ip: '198.51.100.2', status: 'unconfirmed', source: 'manual' },
    { tenantId: B, ip: '198.51.100.3', status: 'ours', source: 'agent', lastSeen: new Date() },
  ] as never)
  await t.db.insert(breachRegister).values([
    { tenantId: A, title: 'Lost laptop', awareAt: ago(DAY), commissionerNotifiedAt: ago(HOUR) },
    { tenantId: A, title: 'Misdirected email', awareAt: ago(DAY), commissionerNotifiedAt: ago(HOUR), subjectsNotifiedAt: ago(HOUR) },
    { tenantId: B, title: 'Other', awareAt: ago(DAY) },
  ] as never)

  const sealed = await sealSecret(SECRET, KEY)
  const snipe = (await t.db.insert(integrations).values({ tenantId: A, kind: 'snipeit', name: 'Snipe-IT HQ', settings: { url: SETTINGS_URL }, secret: sealed, secretHint: 'rint',
    enabled: true, lastSyncAt: ago(HOUR), lastSyncOk: true, lastCounts: { added: 2, changed: 0 }, createdAt: ago(3 * DAY) } as never).returning())[0]!
  await t.db.insert(integrations).values({ tenantId: A, kind: 'spreadsheet', name: 'Asset sheet', settings: {}, enabled: false, lastSyncOk: false, lastError: 'bad file', createdAt: ago(2 * DAY) } as never)
  await t.db.insert(integrations).values({ tenantId: B, kind: 'snipeit', name: 'Snipe-IT B', settings: { url: SETTINGS_URL }, secret: sealed } as never)
  await t.db.insert(sourceRecords).values([
    { integrationId: snipe.integrationId, tenantId: A, externalId: 'i-0abc', hash: 'h1', data: { name: 'Web-Server-One', ips: ['10.9.9.9', '10.9.9.10'], cloud: { region: 'eu-west-1' } }, changedAt: ago(DAY) },
    { integrationId: snipe.integrationId, tenantId: A, externalId: 'x-2', hash: 'h2', data: { name: 'gone-box', ips: ['10.1.1.1'] }, removedAt: ago(HOUR) },
  ] as never)

  const admin = { userId: 'u-admin', role: 'tenant_superadmin', tenantId: A, actions: ALL_ACTIONS } satisfies ToolUser
  const userB: ToolUser = { userId: 'u-b', role: 'tenant_superadmin', tenantId: B, actions: ALL_ACTIONS }
  return { t, env, A, B, ids: { web, pc, sw, other, e1, e2, eB }, adv1, advB, snipe, admin, userB }
}
type W = Awaited<ReturnType<typeof world>>
const ctxOf = (w: W, user: ToolUser, tenantId?: string): ToolContext => ({ db: w.t.db, env: w.env, user, tenantId })
const tool = (n: string): ToolDef => TOOLS.find(x => x.name === n)!
const runT = (w: W, n: string, args: unknown, user: ToolUser = w.admin, tenantId: string | null = w.A) => runTool(ctxOf(w, user, tenantId ?? undefined), tool(n), args) as Promise<any>

test('get_section returns the same text for a fixed seed', async () => {
  const w = await world()
  try {
    const run = sectionsRunner(w.env, w.admin, null)
    const before = w.t.stats.statements
    assert.deepEqual(await run('alert_rules', {}), {
      targets_hours: { compromise: 24, kev_exposed: 168, kev: 336, critical: 48, high: 720, medium: 2160, low: 4320, review: 168 },
      targets_days: { compromise: 1, kev_exposed: 7, kev: 14, critical: 2, high: 30, medium: 90, low: 180, review: 7 },
      response_hours: { P1: 1, P2: 4, P3: 24, P4: 72 },
      custom: ['critical'],
    })
    assert.deepEqual(await run('report_history', {}), { weeks: [
      { week_start: '2026-12-07', posture_score: 71, assets_total: 5, open_end: null, overdue_end: null, new: null, resolved: null, on_time_pct: null, kev_open_end: null, backfilled: true },
      { week_start: '2026-11-30', posture_score: 80, assets_total: 4, open_end: 3, overdue_end: 1, new: 2, resolved: 1, on_time_pct: 90, kev_open_end: 1, backfilled: false },
    ] })
    const integ = await run('integrations', {}) as { integrations: Record<string, unknown>[] }
    assert.deepEqual(integ, { integrations: [
      { name: 'Asset sheet', kind: 'spreadsheet', enabled: false, last_sync_at: null, last_sync_ok: false, last_error: 'bad file', last_counts: null },
      { name: 'Snipe-IT HQ', kind: 'snipeit', enabled: true, last_sync_at: integ.integrations[1]!.last_sync_at, last_sync_ok: true, last_error: null, last_counts: { added: 2, changed: 0 } },
    ] })
    assert.match(String(integ.integrations[1]!.last_sync_at), /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/)
    const feed = await run('threat_feed', { value: 'EVIL.example' }) as any
    assert.deepEqual(feed.by_type, { cve: 1, domain: 1, ip: 1 })
    assert.deepEqual(feed.by_source, { 'CISA KEV': 1, MyCERT: 1, OTX: 1 })
    assert.equal(feed.total, 3)
    assert.deepEqual({ ...feed.match, first_seen: undefined, last_seen: undefined }, { indicator_type: 'domain', source: 'MyCERT', malware_family: 'Emotet', confidence_score: '0.80', first_seen: undefined, last_seen: undefined })
    const none = await run('threat_feed', { value: 'b-only.example' }) as any
    assert.equal(none.match, null, 'another tenant\'s indicator is not matched')
    assert.deepEqual(await run('public_addresses', {}), { items: [
      { ip: '198.51.100.1', source: 'manual', status: 'ours', blocklists: null, last_seen: null },
      { ip: '198.51.100.2', source: 'manual', status: 'unconfirmed', blocklists: null, last_seen: null },
    ] })
    // the platform superadmin: counts only, every tenant
    const platform = { userId: 'p', role: 'superadmin', tenantId: null, actions: ALL_ACTIONS }
    assert.deepEqual(await sectionsRunner(w.env, platform, null)('public_addresses', {}), { counts: { by_status: { ours: 2, unconfirmed: 1 } } })
    const all = await sectionsRunner(w.env, platform, null)('threat_feed', {}) as any
    assert.equal(all.total, 4)
    assert.deepEqual(all.by_type, { cve: 1, domain: 2, ip: 1 })
    assert.ok(w.t.stats.statements - before > 0)
    assert.ok(SECTION_SUBREQUESTS >= 3)
    // a second run says the same
    assert.deepEqual(await run('alert_rules', {}), await run('alert_rules', {}))
    // frameworks breach counts are numbers
    const fw = await loadFrameworksForChat(w.env)(w.A)
    assert.deepEqual(fw.breaches, { total: 2, commissioner_notified: 2, subjects_notified: 1 })
    assert.equal((await loadFrameworksForChat(w.env)(undefined)).breaches.total, 3)
    const fr = await frameworksRunner(w.env, w.admin, null)('pdpa') as any
    assert.equal(fr.frameworks.length, 1)
  } finally { w.t.close() }
})

test('list_integration lists names and status without secrets', async () => {
  const w = await world()
  const realFetch = globalThis.fetch
  try {
    const asset = { id: 7, name: 'LAPTOP-7', asset_tag: 'A-7', serial: 'SER-7', status_label: { name: 'Deployed', status_meta: 'deployed' } }
    const calls: string[] = []
    globalThis.fetch = (async (input: unknown, init: RequestInit = {}) => {
      calls.push(String(input))
      assert.equal((init.headers as Record<string, string>)['Authorization'] ?? (init.headers as Record<string, string>)['authorization'], `Bearer ${SECRET}`)
      return new Response(JSON.stringify({ total: 1, rows: [asset] }), { status: 200 })
    }) as typeof fetch
    const q0 = w.t.stats.statements
    const out = await integrationListRunner(w.env, w.admin, null)({ integration: 'snipeit' }) as any
    const queries = w.t.stats.statements - q0
    assert.equal(out.source, 'live')
    assert.deepEqual(out.integration, { name: 'Snipe-IT HQ', kind: 'snipeit' })
    assert.equal(out.complete, true)
    assert.deepEqual(out.records, [{ external_id: '7', name: 'LAPTOP-7', status: 'active', status_label: 'Deployed', region: null, size: null, os: null, asset_tag: 'A-7', private_ips: [], public_ips: [] }])
    assert.equal(queries, 1, 'one query reads the tenant\'s integrations')
    assert.equal(calls.length, 1)
    const text = JSON.stringify(out)
    for (const leak of [SECRET, 'do-not-print', 'sealed', 'SER-7']) assert.ok(!text.includes(leak), 'the result leaks a secret or setting')
    // a tenant with no live integration of the kind
    const none = await integrationListRunner(w.env, w.userB, null)({ integration: 'aws' }) as any
    assert.deepEqual(none, { error: 'No live integration is set up.' })
    // B's snipe row is B's: A's admin never reaches it, and names are those of the signed-in tenant only
    assert.equal(JSON.stringify(out).includes('Snipe-IT B'), false)

  } finally { globalThis.fetch = realFetch; w.t.close() }
})

test('lookup_integration finds the synced hint by name, ip or id, only in the own tenant', async () => {
  const w = await world()
  try {
    const run = (query: string) => integrationRunner(w.env, w.admin, null, {
      integrations: async () => [] as never,
      hint: async () => null, find: async () => ({ ok: true, records: [] }), now: () => Date.now(),
    })({ query })
    assert.deepEqual(await run('web-01'), { error: 'No live integration is set up.' })
    // the default hint query, through the real dependencies (no fetch happens: the integration is read, the lookup has none to run)
    const real = globalThis.fetch
    const seen: string[] = []
    globalThis.fetch = (async (u: unknown) => { seen.push(String(u)); return new Response(JSON.stringify({ total: 0, rows: [] }), { status: 200 }) }) as typeof fetch
    try {
      for (const q of ['web-server-one', 'WEB-SERVER-ONE', '10.9.9.10', 'i-0abc']) {
        const r = await integrationRunner(w.env, w.admin, null)({ query: q }) as any
        assert.equal(r.source, 'live', q)
        assert.deepEqual(r.integration, { name: 'Snipe-IT HQ', kind: 'snipeit' }, q)
      }
      // a removed record and another tenant's records give no hint; the lookup still runs the one live integration
      const r = await integrationRunner(w.env, w.userB, null)({ query: 'web-server-one' }) as any
      assert.deepEqual(r.integration, { name: 'Snipe-IT B', kind: 'snipeit' })
      assert.ok(!JSON.stringify(r).includes(SECRET))
    } finally { globalThis.fetch = real }
  } finally { w.t.close() }
})

test('overview counts are numbers and match seed data', async () => {
  const w = await world()
  try {
    const q0 = w.t.stats.statements
    const o = await loadOverview(w.t.db, { tenantId: w.A, detail: true }) as any
    assert.ok(w.t.stats.statements - q0 <= OVERVIEW_SUBREQUESTS, 'one statement per read')
    // the retired computer is not counted; critical is criticality >= 8; internet-facing counts the override too
    assert.deepEqual(o.assets, { total: 3, critical: 1, internet_facing: 2 })
    assert.equal(o.agents.total, 2)
    assert.deepEqual([o.agents.online, o.agents.offline], [1, 1])
    // scans of the last 7 days: completed, failed, running
    assert.deepEqual({ ...o.scans_last_7_days, last_completed: typeof o.scans_last_7_days.last_completed }, { total: 3, failed: 1, in_progress: 1, last_completed: 'string' })
    assert.match(o.scans_last_7_days.last_completed, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/)
    // open alerts: critical cve (KEV), critical threat intel, a medium port
    assert.deepEqual(o.open_alerts, { total: 3, critical: 2, high: 0, medium: 1, low: 0, new_last_7_days: 2 })
    assert.deepEqual(o.advisories, { active: 1, by_status: { open: 1, resolved: 1 } })
    assert.deepEqual(o.priority_tiers, { compromise: 1, exploited: 1, fix: 0, review: 1 })
    assert.equal(o.overdue_alerts, 2, 'the 40-day KEV alert (14-day target) and the 2-day threat-intel match (24 hours) are past their targets; the port alert is not')
    for (const v of [o.assets.total, o.open_alerts.total, o.priority_tiers.review, o.overdue_alerts, o.posture_score]) assert.equal(typeof v, 'number')
    assert.deepEqual(o.top_priorities.map((p: any) => [p.tier, p.alert_type, p.device, p.internet_facing, typeof p.priority_score]), [
      ['Compromise', 'cti_match', 'PC_02', false, 'number'],
      ['Exploited', 'cve_detected', 'web-01', true, 'number'],
      ['Review', 'port_opened', 'sw-01', true, 'number'],
    ])
    assert.equal(o.top_priorities[1].advisory, w.adv1.advisoryId.slice(0, 8))
    assert.equal(o.top_priorities[0].advisory, null, 'a resolved advisory is not shown')
    assert.equal(o.top_priorities[1].what, 'openssl 3.0.1: 3 CVE(s), 1 known exploited, fixed in 3.0.9')
    assert.match(o.top_priorities[1].due, /^\d{4}-\d\d-\d\dT/)
    // all companies, counts only
    const all = await loadOverview(w.t.db, { detail: false }) as any
    assert.equal(all.assets.total, 4)
    assert.equal(all.open_alerts.total, 4)
    assert.equal('top_priorities' in all, false)
    // the runner: a tenant user is scoped to the own tenant
    const viaRunner = await overviewRunner(w.env, w.admin, null)() as any
    assert.equal(viaRunner.assets.total, 3)
  } finally { w.t.close() }
})

test('MCP tools respect tenant scope', async () => {
  const w = await world()
  try {
    const a = await runT(w, 'search_assets', {})
    assert.deepEqual(a.assets.map((x: any) => x.hostname).sort(), ['PC_02', 'gone', 'sw-01', 'web-01'])
    assert.equal(a.assets[0].hostname, 'web-01', 'highest criticality first')
    assert.equal(a.count, 4)
    assert.equal(typeof a.assets[0].internet_facing, 'boolean')
    // the underscore is a literal, not a wildcard; the match ignores case
    assert.deepEqual((await runT(w, 'search_assets', { query: 'pc_02' })).assets.map((x: any) => x.hostname), ['PC_02'])
    assert.equal((await runT(w, 'search_assets', { query: 'pcx02' })).count, 0)
    assert.deepEqual((await runT(w, 'search_assets', { query: 'WEB' })).assets.map((x: any) => x.hostname), ['web-01'])
    assert.deepEqual((await runT(w, 'search_assets', { internet_facing: true })).assets.map((x: any) => x.hostname), ['web-01'])
    assert.deepEqual((await runT(w, 'search_assets', { device_type: 'network' })).assets.map((x: any) => x.hostname), ['sw-01'])

    // another tenant's asset, alert and advisory are not found
    assert.deepEqual(await runT(w, 'get_asset', { asset_id: w.ids.other }), { error: 'Asset not found' })
    assert.deepEqual(await runT(w, 'explain_alert', { event_id: w.ids.eB }), { error: 'Alert not found' })
    assert.deepEqual(await runT(w, 'get_advisory', { advisory_id: w.advB.advisoryId.slice(0, 8) }), { error: 'Advisory not found' })
    assert.equal((await runT(w, 'get_advisory', { advisory_id: w.adv1.advisoryId })).summary, 'Patch openssl')
    // B's user, B's data
    assert.equal((await runT(w, 'get_asset', { asset_id: w.ids.other }, w.userB, w.B)).hostname, 'web-b')

    const alerts = await runT(w, 'list_alerts', {})
    assert.deepEqual(alerts.alerts.map((x: any) => [x.type, x.severity]), [['cti_match', 'critical'], ['cve_detected', 'critical'], ['port_opened', 'medium']])
    assert.equal((await runT(w, 'list_alerts', { cve_id: 'cve-2024-0001' })).count, 1, 'matched by the alert details, only in this tenant')
    assert.equal((await runT(w, 'list_alerts', { severity: ['medium'] })).count, 1)
    assert.equal((await runT(w, 'list_alerts', { event_type: 'cti_match' })).count, 1)
    assert.equal((await runT(w, 'list_alerts', { asset_id: w.ids.other })).count, 0)

    const ov = await runT(w, 'get_security_overview', {})
    assert.deepEqual(ov.open_alerts_by_severity, { critical: 2, medium: 1 })
    assert.equal(ov.live_advisories, 1)
    assert.equal(ov.total_assets, 3)
    const adv = await runT(w, 'list_advisories', {})
    assert.deepEqual(adv.advisories.map((x: any) => x.summary), ['Patch openssl'])
    assert.equal((await runT(w, 'list_advisories', { status: 'all' })).count, 2)
    assert.equal((await runT(w, 'list_advisories', { status: 'resolved' })).count, 1)
    const cov = await runT(w, 'get_cve_coverage', {})
    assert.deepEqual([cov.total_assets, cov.with_agent], [4, 1])
    assert.equal(typeof cov.cve_checked, 'number')
    const exp = await runT(w, 'explain_alert', { event_id: w.ids.e1 })
    assert.equal(exp.advisory.advisory_id, w.adv1.advisoryId)
    assert.equal(exp.asset.hostname, 'web-01')
    // the CVE lookup counts only this tenant's alerts and assets (the other tenant has the same CVE open)
    const cve = (await runT(w, 'get_asset', { asset_id: w.ids.web }))
    assert.deepEqual(cve.open_alerts_by_severity, { critical: 1 })
    assert.equal(cve.agent.name, 'agent-1')

    // fail closed: no tenant and not the platform superadmin reads nothing
    const none = await runT(w, 'search_assets', {}, { ...w.admin, tenantId: null }, null)
    assert.equal(none.count, 0)
    assert.equal((await runT(w, 'list_alerts', {}, { ...w.admin, tenantId: null }, null)).count, 0)
    assert.equal((await runT(w, 'list_advisories', {}, { ...w.admin, tenantId: null }, null)).count, 0)
    assert.equal((await runT(w, 'get_cve_coverage', {}, { ...w.admin, tenantId: null }, null)).total_assets, 0)
    // the platform superadmin sees every tenant, or the picked one
    const platform: ToolUser = { userId: 'p', role: 'superadmin', tenantId: null, actions: ALL_ACTIONS }
    assert.equal((await runT(w, 'search_assets', { limit: 20 }, platform, null)).count, 5)
    assert.equal((await runT(w, 'search_assets', { limit: 20 }, platform, w.B)).count, 1)
  } finally { w.t.close() }
})

test('MCP lookup_cve counts the open alerts and assets of the own tenant only', async () => {
  const w = await world()
  const realFetch = globalThis.fetch
  try {
    globalThis.fetch = (async () => new Response('{}', { status: 404 })) as typeof fetch
    const r = await runT(w, 'lookup_cve', { cve_id: 'cve-2024-0001' })
    assert.deepEqual(r.in_this_organisation, { open_alerts: 1, affected_assets: 1 })
    assert.equal(r.cisa_kev.listed, true)
    const b = await runT(w, 'lookup_cve', { cve_id: 'CVE-2024-0001' }, w.userB, w.B)
    assert.deepEqual(b.in_this_organisation, { open_alerts: 1, affected_assets: 1 })
    const none = await runT(w, 'lookup_cve', { cve_id: 'CVE-2024-0009' })
    assert.deepEqual(none.in_this_organisation, { open_alerts: 0, affected_assets: 0 })
    assert.equal(none.cisa_kev.listed, false)
    // the chat's own runner reaches the same tool through getDb
    const viaChat = await intelRunner(w.env, w.admin, null)('lookup_cve', { cve_id: 'CVE-2024-0001' }) as any
    assert.deepEqual(viaChat.in_this_organisation, { open_alerts: 1, affected_assets: 1 })
  } finally { globalThis.fetch = realFetch; w.t.close() }
})

test('the MCP endpoint answers a tool call with the own tenant data', async () => {
  const w = await world()
  try {
    const u = await seedUser(w.t.db, { tenantId: w.A, role: 'tenant_superadmin', username: 'boss' })
    const headers = { ...(await authHeaders(w.env, { userId: u, role: 'tenant_superadmin', tenantId: w.A, username: 'boss' })), Accept: 'application/json, text/event-stream' }
    const res = await callApi(w.env, 'POST', '/api/v1/mcp', { headers, body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'get_cve_coverage', arguments: {} } } })
    assert.equal(res.status, 200)
    const body = await res.json() as any
    const data = JSON.parse(body.result.content[0].text)
    assert.equal(data.total_assets, 3 + 1, 'retired assets are listed by coverage, as before')
    assert.equal(typeof data.total_assets, 'number')
  } finally { w.t.close() }
})

test('the advisory chat context reads its rows, and only for the own tenant', async () => {
  const w = await world()
  try {
    const rows = await fetchAdvisoryRows(w.t.db, w.adv1.advisoryId)
    assert.ok(rows)
    assert.deepEqual(rows.cves.map(c => [c.cveId, c.kev, c.cvss, c.epss, c.fixVersions]), [
      ['CVE-2024-0001', true, '9.8', '0.97530', ['3.0.9', '3.0.10']],
      ['CVE-2024-0003', false, '7.5', null, []],
    ], 'KEV first then CVSS; the dismissed finding is left out; fix versions are a list')
    assert.equal(rows.tenantId, w.A)
    const ctx = await loadAdvisoryContext(w.t.db, w.admin, w.adv1.advisoryId)
    assert.ok(ctx)
    const cve = ctx.sources.find(s => s.key.startsWith('cve:CVE-2024-0001'))!
    assert.match(cve.text, /Fixed in: 3\.0\.9, 3\.0\.10/)
    assert.match(ctx.sources.find(s => s.key.startsWith('cve:CVE-2024-0003'))!.text, /no fixed version listed/)
    assert.equal(await loadAdvisoryContext(w.t.db, w.userB, w.adv1.advisoryId), null)
    assert.equal(await loadAdvisoryContext(w.t.db, w.admin, w.advB.advisoryId), null)
  } finally { w.t.close() }
})

test('the heaviest tool calls stay within their statement budgets', async () => {
  const w = await world()
  try {
    const count = async (f: () => Promise<unknown>) => { const s = w.t.stats.statements; await f(); return w.t.stats.statements - s }
    const counts = {
      overview: await count(() => loadOverview(w.t.db, { tenantId: w.A, detail: true })),
      threat_feed: await count(() => sectionsRunner(w.env, w.admin, null)('threat_feed', { value: 'evil.example' })),
      advisoryContext: await count(() => fetchAdvisoryRows(w.t.db, w.adv1.advisoryId)),
      searchAssets: await count(() => runT(w, 'search_assets', { query: 'web' })),
      getAsset: await count(() => runT(w, 'get_asset', { asset_id: w.ids.web })),
    }
    assert.deepEqual(counts, { overview: 6, threat_feed: 3, advisoryContext: 4, searchAssets: 1, getAsset: 5 })
    assert.ok(counts.overview <= OVERVIEW_SUBREQUESTS && counts.threat_feed <= sectionCost('threat_feed'))
  } finally { w.t.close() }
})
