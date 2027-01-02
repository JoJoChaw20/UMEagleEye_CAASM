// The assets routes (routes/assets.ts) on D1: list filters, sort and paging, the detail JSON types,
// importance (the AFTER trigger re-read), bulk edit, delete, merge statements, and the rest of the handlers.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import {
  agents, assetAddresses, assetDrift, assetIdentifiers, assetMerges, assetSoftware, assetSources, assets, auditLogs, cveFindings, dependencies,
  events, sboms, scanResults, topologyNodes,
} from '../db/schema.d1'
import { LEVEL_SCORE } from '../lib/importance'
import { scoreAsset, ACTIVE_MODEL } from '../lib/rescore'
import { mergeOpToStmts } from './assets'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as any
const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - days * DAY)
// what other areas still log until they are ported (threat-intel match, "Seen by" write, alert hygiene)

async function world() {
  const t = testDb()
  const env = testEnv(t, { REPORTS_BUCKET: { delete: async () => {} } as never })
  const tenantId = await seedTenant(t.db)
  const otherTenant = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  // the topology rebuild a write queues in the background (services/relationshipRefresh.ts, another area) finds its lock held and stays out
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const get = (path: string) => callApi(env, 'GET', `/api/v1/assets${path}`, { headers })
  const send = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/assets${path}`, { headers, body })
  return { t, env, tenantId, otherTenant, userId, headers, get, send }
}
const names = (body: any) => body.items.map((i: any) => i.hostname)

test('GET assets ?gap=no_snmp lists network devices without an SNMP system description, as the dashboard counts them', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const tenantId = w.tenantId
    await seedAsset(d, { tenantId, hostname: 'sw-managed', deviceType: 'network', osInfo: { snmp_sysdescr: 'Cisco IOS' } } as never)
    await seedAsset(d, { tenantId, hostname: 'sw-plain', deviceType: 'network', osInfo: { ports: [22] } } as never)
    await seedAsset(d, { tenantId, hostname: 'sw-null', deviceType: 'network' } as never)
    await seedAsset(d, { tenantId, hostname: 'sw-odd', deviceType: 'network', osInfo: { snmp_sysdescr: 5 } } as never)
    await seedAsset(d, { tenantId, hostname: 'pc', deviceType: 'workstation' } as never)
    assert.deepEqual(names(await json(await w.get('?gap=no_snmp'))).sort(), ['sw-null', 'sw-odd', 'sw-plain'])
  } finally { w.t.close() }
})

test('GET assets list filters, pages and sorts like Neon (NULL last)', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const tenantId = w.tenantId
    const alpha = await seedAsset(d, { tenantId, hostname: 'Alpha-Web', ipAddress: '10.0.0.1', deviceType: 'server', source: 'scan_active', inMyAssets: true,
      lastScanned: ago(2), createdAt: ago(60), osInfo: { ports: [22, '443/tcp'] }, isInternetFacing: true, personalData: 'sensitive', owner: 'Ana' })
    const beta = await seedAsset(d, { tenantId, hostname: 'beta-db', ipAddress: '10.0.0.2', deviceType: 'server', source: 'scan_active', lastScanned: ago(1), createdAt: ago(50), hardwareVendor: 'Dell' })
    const gamma = await seedAsset(d, { tenantId, hostname: 'gamma', ipAddress: '10.0.0.3', deviceType: 'workstation', source: 'agent', inventoryCollectedAt: ago(1.5), createdAt: ago(40),
      endpointInventory: { platform: 'windows' }, postureChecks: [{ id: 'fw', state: 'bad' }], owner: '  ' })
    // never seen: NULL Last seen sorts last, newest created first among them
    await seedAsset(d, { tenantId, hostname: 'delta', ipAddress: '10.0.0.4', deviceType: 'unknown', source: 'manual', createdAt: ago(20) })
    await seedAsset(d, { tenantId, hostname: 'epsilon', ipAddress: '10.0.0.5', deviceType: 'iot', source: 'scan_passive', createdAt: ago(3), hardwareVendor: 'Acme' })
    // out of service, archived and another tenant's asset stay out of the default list
    await seedAsset(d, { tenantId, hostname: 'retired-one', lifecycle: 'retired', lastScanned: ago(1) })
    await seedAsset(d, { tenantId, hostname: 'archived-one', source: 'scan_active', lastScanned: ago(80), archivedAt: ago(20), createdAt: ago(90) })
    await seedAsset(d, { tenantId: w.otherTenant, hostname: 'foreign', lastScanned: ago(1) })
    await d.insert(assetAddresses).values({ assetId: beta, tenantId, ipAddress: '192.168.9.9', macAddress: 'aa:bb:cc:00:11:22', endedAt: ago(5) })
    await d.insert(assetAddresses).values({ assetId: beta, tenantId, ipAddress: '10.0.0.2' })

    const res = await w.get('')
    assert.equal(res.status, 200)
    const all = await json(res)
    // newest sighting first (beta 1d, gamma 1.5d via its inventory, alpha 2d); never seen last, newest created first
    assert.deepEqual(names(all), ['beta-db', 'gamma', 'Alpha-Web', 'epsilon', 'delta'])
    assert.equal(all.total, 5)
    assert.equal(typeof all.total, 'number')
    assert.equal(all.page, 1)
    const [first, second, third, fourth] = all.items
    assert.equal(first.addressCount, 2)
    assert.equal(typeof first.addressCount, 'number')
    assert.equal(typeof first.isInternetFacing, 'boolean')
    assert.equal(third.isInternetFacing, true)
    assert.equal(typeof first.inMyAssets, 'boolean')
    assert.deepEqual(third.osInfo, { ports: [22, '443/tcp'] })
    assert.ok(Array.isArray(first.tags))
    assert.equal(first.archived, false)
    assert.match(first.lastSeen, ISO)
    assert.match(second.lastSeen, ISO, 'gamma: the newest sighting is its inventory')
    assert.equal(fourth.lastSeen, null, 'never seen: null, not a string')
    assert.equal('endpointInventory' in first, false, 'list rows stay light')
    assert.deepEqual(first.sources, [])
    assert.deepEqual(first.seenBy, [])

    // paging keeps the order
    assert.deepEqual(names(await json(await w.get('?page=2&limit=2'))), ['Alpha-Web', 'epsilon'])
    assert.equal((await json(await w.get('?page=2&limit=2'))).total, 5)

    // filters; a mixed-case term finds the lower-case name (ILIKE)
    assert.deepEqual(names(await json(await w.get('?hostname=ALPHA'))), ['Alpha-Web'])
    assert.deepEqual(names(await json(await w.get('?device_type=server'))), ['beta-db', 'Alpha-Web'])
    assert.deepEqual(names(await json(await w.get('?search=BETA'))), ['beta-db'])
    assert.deepEqual(names(await json(await w.get('?search=dell'))), ['beta-db'], 'hardware vendor, any case')
    const byOldIp = await json(await w.get('?search=192.168.9'))
    assert.deepEqual(names(byOldIp), ['beta-db'], 'an ended address still finds the device')
    assert.deepEqual(byOldIp.items[0].matches.length > 0, true)
    assert.deepEqual(names(await json(await w.get('?search=AA:BB:CC:00:11:22'))), ['beta-db'], 'a full MAC, any case')
    assert.deepEqual(names(await json(await w.get('?search=bb:cc:00'))), ['beta-db'], 'a MAC fragment')
    assert.deepEqual(names(await json(await w.get('?search=B_TA'))), ['beta-db'], 'an underscore is a one-character wildcard, as in Postgres ILIKE')
    assert.deepEqual(names(await json(await w.get('?internet_facing=true'))), ['Alpha-Web'])
    assert.deepEqual(names(await json(await w.get('?port=443'))), ['Alpha-Web'])
    assert.deepEqual(names(await json(await w.get('?port=22'))), ['Alpha-Web'])
    assert.deepEqual(names(await json(await w.get('?port=80'))), [])
    assert.deepEqual(names(await json(await w.get('?personal_data=marked'))), ['Alpha-Web'])
    assert.deepEqual(names(await json(await w.get('?personal_data=sensitive'))), ['Alpha-Web'])
    assert.deepEqual(names(await json(await w.get('?in_my_assets=true'))), ['Alpha-Web'])
    assert.equal((await json(await w.get('?in_my_assets=false'))).total, 4)
    assert.deepEqual(names(await json(await w.get('?source=agent'))), ['gamma'])
    assert.deepEqual(names(await json(await w.get('?asset_id=' + alpha))), ['Alpha-Web'])

    // coverage gaps (the dashboard's hygiene cards)
    assert.deepEqual(names(await json(await w.get('?gap=new_7d'))), ['epsilon'], 'created within a week, not a manual one')
    assert.deepEqual(names(await json(await w.get('?gap=unidentified'))), ['delta'], 'unknown type; epsilon has a vendor')
    assert.deepEqual(names(await json(await w.get('?gap=stale'))), ['epsilon'], 'a sensor asset never seen (delta is manual)')
    assert.deepEqual(names(await json(await w.get('?gap=owner'))), ['beta-db', 'gamma', 'epsilon', 'delta'], 'blank owner counts as none')
    assert.deepEqual(names(await json(await w.get('?gap=no_agent'))), ['beta-db', 'Alpha-Web'], 'a server with no inventory (gamma has one)')
    assert.deepEqual(names(await json(await w.get('?gap=no_sbom'))), ['beta-db', 'gamma', 'Alpha-Web'])
    assert.deepEqual(names(await json(await w.get('?gap=posture_issues'))), ['gamma'], 'a failed posture check, no baseline')

    // lifecycle: hidden by default, found on request
    assert.deepEqual(names(await json(await w.get('?lifecycle=out_of_service'))), ['retired-one'])
    assert.deepEqual(names(await json(await w.get('?lifecycle=archived'))), ['archived-one'])
    assert.equal((await json(await w.get('?lifecycle=all'))).total, 7)
    assert.equal((await json(await w.get('?lifecycle=in_use'))).total, 5)

    // chip counts per device type
    const counts = (await json(await w.get('?counts=1&device_type=iot'))).counts
    assert.deepEqual(counts, { types: { server: 2, workstation: 1, unknown: 1, iot: 1 } })
    assert.equal(typeof counts.types.server, 'number')

    // "Seen by" and the tools listing a device, one query each
    await d.insert(assetSources).values({ assetId: beta, tenantId, sourceKind: 'agent', sourceRef: 'a-1', firstSeen: ago(9), lastSeen: ago(1) })
    assert.deepEqual(names(await json(await w.get('?seen_by=agent'))), ['beta-db'])
    const seen = (await json(await w.get('?seen_by=agent'))).items[0].seenBy
    assert.equal(seen[0].kind, 'agent')
    assert.match(seen[0].lastSeen, ISO)
    assert.deepEqual(names(await json(await w.get('?seen_by=integration'))), [])
  } finally { w.t.close() }
})

test('GET assets list: a page of 200 and a superadmin tenant filter stay within the parameter limit', async () => {
  const w = await world()
  try {
    for (let i = 0; i < 130; i++) await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: `h${String(i).padStart(3, '0')}`, lastScanned: ago(1 + i / 1000), source: 'scan_active' })
    await seedAsset(w.t.db, { tenantId: w.otherTenant, hostname: 'foreign', lastScanned: ago(1) })
    const body = await json(await w.get('?limit=200&counts=1'))
    assert.equal(body.items.length, 130)
    assert.equal(body.total, 130)
    assert.equal(body.counts.types.unknown, 130)
    assert.equal(body.limit, 200)
  } finally { w.t.close() }
})

test('asset detail returns jsonb fields as objects and booleans as booleans', async () => {
  const w = await world()
  try {
    const id = await seedAsset(w.t.db, {
      tenantId: w.tenantId, hostname: 'srv1', ipAddress: '10.1.1.1', deviceType: 'server', isInternetFacing: true, inMyAssets: true,
      osInfo: { name: 'Ubuntu', ports: [22, 80] }, tags: ['prod', 'eu'], fieldOrigin: { hostname: { from: 'manual', at: '2026-12-01T00:00:00.000Z' } },
      endpointInventory: { platform: 'linux', os: { role: 'server' } }, personalData: 'personal', lastScanned: ago(3), archivedAt: ago(1), createdAt: ago(100),
      baselineState: { hostname: 'srv1', auto_set: false },
    })
    const sw = await json(await w.get(`/${id}`))
    assert.equal(sw.assetId, id)
    assert.equal(sw.isInternetFacing, true)
    assert.equal(sw.inMyAssets, true)
    assert.equal(sw.internetFacingOverride, null)
    assert.deepEqual(sw.osInfo, { name: 'Ubuntu', ports: [22, 80] })
    assert.deepEqual(sw.tags, ['prod', 'eu'])
    assert.deepEqual(sw.fieldOrigin, { hostname: { from: 'manual', at: '2026-12-01T00:00:00.000Z' } })
    assert.deepEqual(sw.endpointInventory, { platform: 'linux', os: { role: 'server' } })
    assert.deepEqual(sw.baselineState, { hostname: 'srv1', auto_set: false })
    assert.deepEqual(sw.agents_here, [])
    assert.deepEqual(sw.seenBy, [])
    assert.equal(typeof sw.criticalityScore, 'number')
    assert.match(sw.createdAt, ISO)
    assert.match(sw.lastSeen, ISO)
    assert.equal(sw.archived, true)
    assert.match(sw.archive_deletes_at, ISO)
    assert.equal(sw.securityBaselinePercent, null)
    assert.equal(sw.removable_media !== undefined, true)
    assert.equal((await w.get(`/${crypto.randomUUID()}`)).status, 404)

    // address timeline, software, baseline
    await w.t.db.insert(assetAddresses).values([
      { assetId: id, tenantId: w.tenantId, ipAddress: '10.1.1.1', lastSeen: ago(1) },
      { assetId: id, tenantId: w.tenantId, ipAddress: '10.1.1.0', lastSeen: ago(8), endedAt: ago(7) },
    ])
    const addr = await json(await w.get(`/${id}/addresses`))
    assert.deepEqual(addr.addresses.map((a: any) => [a.ipAddress, a.isCurrent]), [['10.1.1.1', true], ['10.1.1.0', false]])
    assert.match(addr.addresses[0].firstSeen, ISO)
    await w.t.db.insert(assetSoftware).values([{ assetId: id, name: 'zlib', version: '1.2' }, { assetId: id, name: 'Apache', version: '2.4' }, { assetId: id, name: 'apache', version: '2.2' }])
    const software = await json(await w.get(`/${id}/software`))
    assert.deepEqual(software.items.map((s: any) => `${s.name} ${s.version}`), ['apache 2.2', 'Apache 2.4', 'zlib 1.2'], 'case-insensitive name, then version')
    assert.equal(software.total, 3)
    const baseline = await json(await w.get(`/${id}/baseline`))
    assert.deepEqual(baseline.baseline_state, { hostname: 'srv1', auto_set: false })
    assert.match(baseline.updated_at, ISO)
    assert.equal((await w.get(`/not-a-uuid/software`)).status, 400)
  } finally { w.t.close() }
})

test('setting criticality_override returns criticality_score equal to the override', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const id = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'pinned', ipAddress: '10.2.2.2', deviceType: 'workstation', criticalityScore: 3 })
    const set = await w.send('PATCH', `/${id}`, { importance: 'critical', importance_reason: 'runs the payroll' })
    assert.equal(set.status, 200)
    const body = await json(set)
    assert.equal(body.criticalityOverride, LEVEL_SCORE.critical)
    assert.equal(body.criticalityScore, LEVEL_SCORE.critical, 'the response carries the score the trigger set, not the one the UPDATE wrote')
    assert.equal(body.criticalityOverrideReason, 'runs the payroll')
    assert.match(body.criticalityOverrideAt, ISO)
    const stored = w.t.raw.prepare('SELECT criticality_score s, criticality_override o FROM assets WHERE asset_id = ?').get(id) as { s: number; o: number }
    assert.deepEqual({ ...stored }, { s: 9, o: 9 })
    const audit = w.t.raw.prepare("SELECT new_state FROM audit_logs WHERE action_type = 'asset.importance' AND target_entity = ?").get(id) as { new_state: string }
    assert.deepEqual(JSON.parse(audit.new_state), { override: 'critical', reason: 'runs the payroll' })

    // other edits keep the override; "automatic again" gives the computed score back
    const rename = await json(await w.send('PATCH', `/${id}`, { hostname: 'renamed', owner: 'Sam', location: 'Lab 2', tags: ['a', 'a', 'b'], department: ' IT ' }))
    assert.equal(rename.criticalityScore, 9)
    assert.equal(rename.hostname, 'renamed')
    assert.deepEqual(rename.tags, ['a', 'b'])
    assert.equal(rename.department, 'IT')
    assert.equal(rename.fieldOrigin.owner.from, 'manual')
    assert.equal(rename.fieldOrigin.location.from, 'manual')
    const auto = await json(await w.send('PATCH', `/${id}`, { importance: null }))
    assert.equal(auto.criticalityOverride, null)
    assert.notEqual(auto.criticalityScore, 9)
    assert.equal(auto.criticalityScore, scoreAsset({ deviceType: 'workstation', deviceTypeSource: 'auto', isInternetFacing: false, hostname: 'renamed', osInfo: {}, owner: 'Sam' }, ACTIVE_MODEL), 'scored from its own facts')

    // clearing a name empties it and drops its origin (the key leaves field_origin)
    const cleared = await json(await w.send('PATCH', `/${id}`, { location: '', hostname: 'again' }))
    assert.equal(cleared.location, null)
    assert.equal('location' in cleared.fieldOrigin, false)
    assert.equal(cleared.fieldOrigin.hostname.from, 'manual')

    // a reason is required with a level
    assert.equal((await w.send('PATCH', `/${id}`, { importance: 'high', importance_reason: 'x' })).status, 400)
    // device type and exposure; lifecycle audit; restore; My Assets membership
    const typed = await json(await w.send('PATCH', `/${id}`, { device_type: 'server', is_internet_facing: true, lifecycle: 'in_stock', ip_address: '10.2.2.3', mac_address: 'AA-BB-CC-DD-EE-FF', in_my_assets: true }))
    assert.equal(typed.deviceType, 'server')
    assert.equal(typed.deviceTypeSource, 'manual')
    assert.equal(typed.isInternetFacing, true)
    assert.equal(typed.internetFacingOverride, true)
    assert.equal(typed.macAddress, 'aa:bb:cc:dd:ee:ff')
    assert.equal(typed.lifecycle, 'in_stock')
    assert.match(typed.lifecycleAt, ISO)
    const actions = (w.t.raw.prepare('SELECT action_type a FROM audit_logs WHERE target_entity = ? ORDER BY a').all(id) as { a: string }[]).map((r) => r.a)
    assert.deepEqual(actions, ['asset.device_type', 'asset.importance', 'asset.importance', 'asset.lifecycle', 'asset.my_assets_add'])
    const addresses = await w.t.db.select().from(assetAddresses).where(eq(assetAddresses.assetId, id))
    assert.equal(addresses.some((a) => a.ipAddress === '10.2.2.3' && a.endedAt === null), true, 'the current address follows the IP')
    await w.t.db.update(assets).set({ archivedAt: ago(2) }).where(eq(assets.assetId, id))
    const restored = await json(await w.send('PATCH', `/${id}`, { restore: true }))
    assert.equal(restored.archivedAt, null)
    assert.equal((await w.send('PATCH', `/${crypto.randomUUID()}`, { hostname: 'x' })).status, 404)
    const fromAuto = await json(await w.send('PATCH', `/${id}`, { device_type_source: 'auto' }))
    assert.equal(fromAuto.deviceTypeSource, 'auto')
    assert.equal((await w.send('PATCH', `/${id}`, { device_type: 'iot', device_type_source: 'auto' })).status, 400)
    assert.equal((await w.send('PATCH', `/${id}`, { mac_address: 'zz' })).status, 400)

    // update_baseline folds the edited tracked fields into an existing baseline
    await w.t.db.update(assets).set({ baselineState: { hostname: 'again', device_type: 'server', is_internet_facing: true, auto_set: false } }).where(eq(assets.assetId, id))
    const based = await json(await w.send('PATCH', `/${id}`, { hostname: 'third', update_baseline: true }))
    assert.equal(based.baselineState.hostname, 'third')
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('POST assets creates, adopts and tags; the response carries the stored row', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const created = await w.send('POST', '', {
      hostname: 'new-box', device_type: 'server', os_info: { name: 'Debian' }, serial_number: ' ab-12 ', asset_tag: 'AT-1', tags: ['x'], lifecycle: 'in_stock', importance: undefined,
    })
    assert.equal(created.status, 201)
    const body = await json(created)
    assert.equal(body.hostname, 'new-box')
    assert.equal(body.serialNumber, 'AB-12')
    assert.equal(body.inMyAssets, true)
    assert.equal(body.deviceTypeSource, 'manual')
    assert.deepEqual(body.osInfo, { name: 'Debian' })
    assert.deepEqual(body.tags, ['x'])
    assert.equal(body.fieldOrigin.serial_number.from, 'manual')
    assert.equal(body.criticalityScore, scoreAsset({ deviceType: 'server', deviceTypeSource: 'manual', isInternetFacing: false, hostname: 'new-box', osInfo: { name: 'Debian' }, owner: undefined }, ACTIVE_MODEL))
    assert.match(body.createdAt, ISO)
    assert.equal((await w.send('POST', '', {})).status, 400)

    // the same serial again adopts that asset (a strong key) instead of making a second one
    const again = await w.send('POST', '', { serial_number: 'ab-12', owner: 'Dee', location: 'Rack 4' })
    assert.equal(again.status, 200)
    const adopted = await json(again)
    assert.equal(adopted.assetId, body.assetId)
    assert.equal(adopted.owner, 'Dee')
    assert.equal(adopted.fieldOrigin.owner.from, 'manual')
    assert.equal(adopted.fieldOrigin.location.from, 'manual')
    assert.equal(adopted.fieldOrigin.serial_number.from, 'manual', 'the earlier origin is kept')
    const tagHit = await json(await w.send('POST', '', { asset_tag: 'at-1', hostname: 'renamed-by-tag' }))
    assert.equal(tagHit.assetId, body.assetId, 'the tag matches without case')
    assert.equal(tagHit.hostname, 'renamed-by-tag')
    assert.equal((await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))).length, 1)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('POST assets/bulk sets one value for 150 assets with the lists as one parameter', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const ids: string[] = []
    for (let i = 0; i < 150; i++) ids.push(await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: `b${i}`, owner: i === 0 ? 'Old' : null, deviceType: 'workstation' }))
    const foreign = await seedAsset(w.t.db, { tenantId: w.otherTenant, hostname: 'foreign' })
    const res = await w.send('POST', '/bulk', { asset_ids: ids, owner: ' Ops ', location: 'HQ', lifecycle: 'in_repair' })
    assert.equal(res.status, 200)
    assert.deepEqual(await json(res), { updated: 150, status_changed: 150 })
    const rows = await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))
    assert.equal(rows.length, 150)
    assert.equal(rows.every((r) => r.owner === 'Ops' && r.location === 'HQ' && r.lifecycle === 'in_repair'), true)
    assert.equal(rows.every((r) => r.fieldOrigin && (r.fieldOrigin as any).owner.from === 'manual' && (r.fieldOrigin as any).lifecycle.from === 'manual'), true)
    assert.equal(rows.every((r) => r.lifecycleAt instanceof Date), true)
    const counts = w.t.raw.prepare("SELECT action_type a, count(*) n FROM audit_logs GROUP BY action_type ORDER BY a").all() as { a: string; n: number }[]
    assert.deepEqual(counts.map((c) => [c.a, c.n]), [['asset.bulk_edit', 1], ['asset.lifecycle', 150]])

    // the status date moves only where the status changes
    const before = w.t.raw.prepare('SELECT lifecycle_at v FROM assets WHERE asset_id = ?').get(ids[0]!) as { v: string }
    const same = await json(await w.send('POST', '/bulk', { asset_ids: ids.slice(0, 3), lifecycle: 'in_repair' }))
    assert.deepEqual(same, { updated: 3, status_changed: 0 })
    assert.equal((w.t.raw.prepare('SELECT lifecycle_at v FROM assets WHERE asset_id = ?').get(ids[0]!) as { v: string }).v, before.v)

    // an empty owner clears it and drops its origin; importance by hand pins the score
    await w.send('POST', '/bulk', { asset_ids: ids.slice(0, 2), owner: '' })
    const cleared = (await w.t.db.select().from(assets).where(eq(assets.assetId, ids[0]!)))[0]!
    assert.equal(cleared.owner, null)
    assert.equal('owner' in (cleared.fieldOrigin as object), false)
    assert.equal(cleared.lifecycle, 'in_repair')
    const pinned = await json(await w.send('POST', '/bulk', { asset_ids: ids.slice(0, 5), importance: 'high', importance_reason: 'board asked' }))
    assert.equal(pinned.updated, 5)
    assert.deepEqual(w.t.raw.prepare('SELECT DISTINCT criticality_score s FROM assets WHERE asset_id IN (?, ?)').all(ids[0]!, ids[4]!).map((r: any) => r.s), [7], 'the trigger holds the score at the level')
    const back = await json(await w.send('POST', '/bulk', { asset_ids: ids.slice(0, 5), importance: 'auto' }))
    assert.equal(back.updated, 5)
    assert.equal((w.t.raw.prepare('SELECT criticality_override o FROM assets WHERE asset_id = ?').get(ids[0]!) as any).o, null)
    // back to automatic: the score is worked out again right away, so the pin of 7 is gone
    assert.deepEqual(w.t.raw.prepare('SELECT DISTINCT criticality_score s FROM assets WHERE asset_id IN (?, ?)').all(ids[0]!, ids[4]!).map((r: any) => r.s), [3], 'rescored from the model, not left at 7')

    // validation and tenant scope
    assert.equal((await w.send('POST', '/bulk', { asset_ids: [...ids.slice(0, 2), foreign], owner: 'x' })).status, 404)
    assert.equal((await w.send('POST', '/bulk', { asset_ids: ids.slice(0, 2) })).status, 400)
    assert.equal((await w.send('POST', '/bulk', { asset_ids: ids.slice(0, 2), importance: 'low', importance_reason: '' })).status, 400)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('PUT personal-data, DELETE inventory, baseline, score and per-asset rescore', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const id = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'pc', deviceType: 'workstation', ipAddress: '10.3.3.3', criticalityScore: 1,
      endpointInventory: { platform: 'windows' }, inventoryCollectedAt: ago(1), osInfo: { ports: [3389] } })
    await w.t.db.insert(assetSoftware).values([{ assetId: id, name: 'a' }, { assetId: id, name: 'b' }])
    await w.t.db.insert(assetIdentifiers).values({ assetId: id, tenantId: w.tenantId, kind: 'serial', value: 'S1' })

    const pd = await json(await w.send('PUT', `/${id}/personal-data`, { value: 'sensitive' }))
    assert.equal(pd.personal_data, 'sensitive')
    assert.match(pd.personal_data_at, ISO)
    const after = (await w.t.db.select().from(assets).where(eq(assets.assetId, id)))[0]!
    assert.equal(after.personalData, 'sensitive')
    assert.notEqual(after.criticalityScore, 1, 'scored again at once')
    assert.equal((await json(await w.send('PUT', `/${id}/personal-data`, { value: null }))).personal_data_at, null)
    assert.equal((await w.send('PUT', `/${crypto.randomUUID()}/personal-data`, { value: 'none' })).status, 404)

    const score = await json(await w.get(`/${id}/score`))
    assert.equal(score.asset_id, id)
    assert.equal(typeof score.stored_score, 'number')
    assert.equal(score.override, null)
    await w.send('PATCH', `/${id}`, { importance: 'low', importance_reason: 'a spare box' })
    const pinned = await json(await w.get(`/${id}/score`))
    assert.equal(pinned.override.score, 2)
    assert.equal(pinned.override.by, 'boss')
    assert.match(pinned.override.at, ISO)
    assert.equal((await w.get(`/${crypto.randomUUID()}/score`)).status, 404)

    const snap = await json(await w.send('POST', `/${id}/baseline`, {}))
    assert.equal(snap.message, 'Drift baseline set')
    assert.equal(typeof snap.baseline_state, 'object')
    const dry = await json(await w.send('POST', `/${id}/baseline?dry_run=1`, {}))
    assert.equal(dry.dry_run, true)
    assert.equal(dry.had_baseline, true)
    assert.equal((await w.send('POST', `/${crypto.randomUUID()}/baseline`, {})).status, 404)
    await w.t.db.insert(assetDrift).values({ assetId: id, tenantId: w.tenantId, field: 'hostname', fromValue: 'a', toValue: 'b', source: 'scan', outcome: 'open', at: ago(2) })
    await w.t.db.insert(assetDrift).values({ assetId: id, tenantId: w.tenantId, field: 'ports', fromValue: null, toValue: '22', source: 'scan', outcome: 'open', at: ago(1) })
    const drift = await json(await w.get(`/${id}/drift`))
    const ats = drift.items.map((d: any) => d.at)
    assert.deepEqual(ats, [...ats].sort().reverse(), 'newest first')
    assert.deepEqual(drift.items.filter((d: any) => d.source === 'scan').map((d: any) => d.field), ['ports', 'hostname'])
    assert.match(drift.items[0].at, ISO)
    assert.deepEqual((await json(await w.get('/not-a-uuid/drift'))).items, [])
    assert.deepEqual((await json(await w.get('/not-a-uuid/merges'))).merges, [])

    // clear the inventory: counts what it removed, one batch
    const cleared = await json(await w.send('DELETE', `/${id}/inventory`))
    assert.deepEqual(cleared, { cleared: true, software_removed: 2 })
    const row = (await w.t.db.select().from(assets).where(eq(assets.assetId, id)))[0]!
    assert.equal(row.endpointInventory, null)
    assert.equal(row.inventoryCollectedAt, null)
    assert.equal((await w.t.db.select().from(assetSoftware).where(eq(assetSoftware.assetId, id))).length, 0)
    assert.equal((await w.t.db.select().from(assetIdentifiers).where(eq(assetIdentifiers.assetId, id))).length, 0)
    const log = await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'asset.inventory_clear'))
    assert.equal((log[0]!.previousState as any).software_count, 2)
    assert.equal((await w.send('DELETE', `/${crypto.randomUUID()}/inventory`)).status, 404)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('DELETE asset removes it with its children and the discovery log entries; one batch', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const id = await seedAsset(d, { tenantId: w.tenantId, hostname: 'gone', ipAddress: '10.4.4.4', macAddress: 'aa:aa:aa:aa:aa:aa' })
    const keep = await seedAsset(d, { tenantId: w.tenantId, hostname: 'stays', ipAddress: '10.4.4.5' })
    await seedEvent(d, { assetId: id })
    await d.insert(assetAddresses).values({ assetId: id, tenantId: w.tenantId, ipAddress: '10.4.4.4' })
    const [node] = await d.insert(topologyNodes).values({ assetId: id, tenantId: w.tenantId, label: 'n' }).returning()
    const [child] = await d.insert(topologyNodes).values({ assetId: keep, tenantId: w.tenantId, parentNodeId: node!.nodeId }).returning()
    // a discovery record that lists both hosts keeps one; one that lists only this host goes
    const [both] = await d.insert(scanResults).values({ tenantId: w.tenantId, scanType: 'active', hostsDiscovered: 2, rawResults: [{ ip: '10.4.4.4', mac: 'aa:aa:aa:aa:aa:aa' }, { ip: '10.4.4.5', mac: 'bb:bb:bb:bb:bb:bb' }] }).returning()
    const [only] = await d.insert(scanResults).values({ tenantId: w.tenantId, scanType: 'active', hostsDiscovered: 1, rawResults: [{ ip: '10.4.4.4', mac: 'aa:aa:aa:aa:aa:aa' }] }).returning()
    const [sbomScan] = await d.insert(scanResults).values({ tenantId: w.tenantId, scanType: 'sbom', subnet: id, rawResults: [{ ip: '10.4.4.4' }] }).returning()
    const [unrelated] = await d.insert(scanResults).values({ tenantId: w.tenantId, scanType: 'active', rawResults: [{ ip: '10.9.9.9' }] }).returning()
    await d.insert(agents).values({ tenantId: w.tenantId, name: 'ag', apiKeyHash: 'h', hostAssetId: id })

    const res = await w.send('DELETE', `/${id}`)
    assert.equal(res.status, 200)
    const body = await json(res)
    assert.equal(body.message, 'Asset deleted')
    assert.equal(body.discovery_records_deleted, 1)
    assert.equal(body.discovery_entries_removed >= 2, true)
    assert.equal((await d.select().from(assets).where(eq(assets.assetId, id))).length, 0)
    assert.equal((await d.select().from(events).where(eq(events.assetId, id))).length, 0, 'alerts go with it')
    assert.equal((await d.select().from(assetAddresses).where(eq(assetAddresses.assetId, id))).length, 0)
    assert.equal((await d.select().from(topologyNodes).where(eq(topologyNodes.nodeId, node!.nodeId))).length, 0)
    assert.equal((await d.select().from(topologyNodes).where(eq(topologyNodes.nodeId, child!.nodeId)))[0]!.parentNodeId, null, 'a child node becomes a root')
    assert.equal((await d.select().from(agents))[0]!.hostAssetId, null, 'the agent stays, unbound')
    const left = await d.select().from(scanResults)
    assert.deepEqual(left.map((r) => r.scanId).sort(), [both!.scanId, unrelated!.scanId, sbomScan!.scanId].sort())
    assert.equal((left.find((r) => r.scanId === both!.scanId)!.rawResults as any[]).length, 1)
    assert.equal(left.find((r) => r.scanId === both!.scanId)!.hostsDiscovered, 1)
    assert.equal(left.some((r) => r.scanId === only!.scanId), false)
    assert.equal((await d.select().from(assets).where(eq(assets.assetId, keep))).length, 1)
    assert.equal((await d.select().from(auditLogs).where(eq(auditLogs.actionType, 'asset.delete'))).length, 1)
    assert.equal((await w.send('DELETE', `/${id}`)).status, 404)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('duplicates: detect, dismiss with an upsert, undo; the merge dry run counts what would move', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    // two copies of one machine (same MAC) and a third, unrelated one
    const a = await seedAsset(d, { tenantId: w.tenantId, hostname: 'dup-a', ipAddress: '10.5.5.1', macAddress: 'de:ad:be:ef:00:01', source: 'scan_active', lastScanned: ago(1) })
    const b = await seedAsset(d, { tenantId: w.tenantId, hostname: 'dup-a', ipAddress: '10.5.5.9', macAddress: 'de:ad:be:ef:00:01', source: 'manual', inMyAssets: true })
    await seedAsset(d, { tenantId: w.tenantId, hostname: 'other', ipAddress: '10.5.5.2', macAddress: 'de:ad:be:ef:00:02' })
    await d.insert(assetAddresses).values([{ assetId: a, tenantId: w.tenantId, ipAddress: '10.5.5.1', macAddress: 'de:ad:be:ef:00:01' }, { assetId: b, tenantId: w.tenantId, ipAddress: '10.5.5.9', macAddress: 'de:ad:be:ef:00:01' }])
    await d.insert(assetIdentifiers).values({ assetId: a, tenantId: w.tenantId, kind: 'serial', value: 'SER-9' })
    await d.update(assets).set({ serialNumber: 'SER-9' }).where(eq(assets.assetId, b))

    const found = await json(await w.get('/duplicates'))
    assert.equal(found.count, 1)
    assert.deepEqual(found.groups[0].assets.map((x: any) => x.assetId).sort(), [a, b].sort())
    assert.equal(typeof found.safe_count, 'number')
    assert.deepEqual(found.dismissed, [])

    const dry = await json(await w.send('POST', '/merge', { survivor_id: a, loser_ids: [b], dry_run: true }))
    assert.equal(dry.dry_run, true)
    assert.equal(dry.counts.eventsMoved, 0)
    assert.equal(dry.reason_required, false)
    await seedEvent(d, { assetId: b })
    await d.insert(sboms).values({ assetId: b })
    await d.insert(dependencies).values({ assetId: b, name: 'lib', version: '1' } as never)
    const dry2 = await json(await w.send('POST', '/merge', { survivor_id: a, loser_ids: [b], dry_run: true }))
    assert.deepEqual([dry2.counts.eventsMoved, dry2.counts.sbomsMoved, dry2.counts.dependenciesMoved], [1, 1, 1])
    assert.equal((await w.send('POST', '/merge', { survivor_id: a, loser_ids: [a] })).status, 400)
    assert.equal((await w.send('POST', '/merge', { survivor_id: crypto.randomUUID(), loser_ids: [b] })).status, 404)
    const strangers = await seedAsset(d, { tenantId: w.tenantId, hostname: 'x1' })
    const strangers2 = await seedAsset(d, { tenantId: w.tenantId, hostname: 'y2' })
    const noEvidence = await json(await w.send('POST', '/merge', { survivor_id: strangers, loser_ids: [strangers2] }))
    assert.equal(noEvidence.code, 'reason_required')

    // dismiss, again (upsert), list, undo
    const dismissed = await w.send('POST', '/duplicates/dismiss', { asset_ids: [a, b] })
    assert.equal(dismissed.status, 200)
    assert.equal((await json(dismissed)).dismissed, 1)
    assert.equal((await w.send('POST', '/duplicates/dismiss', { asset_ids: [a, b] })).status, 409, 'no longer in a group')
    const after = await json(await w.get('/duplicates'))
    assert.equal(after.count, 0)
    assert.equal(after.dismissed.length, 1)
    assert.match(after.dismissed[0].dismissed_at, ISO)
    assert.equal(after.dismissed[0].dismissed_by, 'boss')
    assert.deepEqual(after.dismissed[0].assets.map((x: any) => x.hostname), ['dup-a', 'dup-a'])
    const undo = await w.send('DELETE', `/duplicates/dismissals/${after.dismissed[0].dismissal_id}`)
    assert.equal(undo.status, 200)
    assert.equal((await json(await w.get('/duplicates'))).count, 1)
    assert.equal((await w.send('DELETE', `/duplicates/dismissals/${crypto.randomUUID()}`)).status, 404)
    assert.equal((await w.send('DELETE', '/duplicates/dismissals/nope')).status, 400)
    assert.equal((await w.send('POST', '/duplicates/dismiss', { asset_ids: [a, strangers] })).status, 409)

    // merge-safe, dry run
    const safe = await json(await w.send('POST', '/duplicates/merge-safe', { dry_run: true }))
    assert.equal(safe.dry_run, true)
    assert.equal(Array.isArray(safe.merged), true)
    assert.equal(safe.remaining, 0)

    // merges that can be undone are listed for the survivor
    await d.insert(assetMerges).values({ tenantId: w.tenantId, survivorId: a, loserIds: [crypto.randomUUID(), crypto.randomUUID()], loserNames: ['x', 'y'], journal: {}, survivorAfter: {}, mergedBy: w.userId, evidence: ['mac'], reason: 'r' })
    await d.insert(assetMerges).values({ tenantId: w.tenantId, survivorId: a, loserIds: [crypto.randomUUID()], journal: {}, survivorAfter: {}, mergedAt: ago(90) })
    await d.insert(assetMerges).values({ tenantId: w.tenantId, survivorId: a, loserIds: [crypto.randomUUID()], journal: {}, survivorAfter: null })
    const merges = await json(await w.get(`/${a}/merges`))
    assert.equal(merges.merges.length, 1, 'old and incomplete ones are not offered')
    assert.equal(merges.merges[0].loser_count, 2)
    assert.equal(typeof merges.merges[0].loser_count, 'number')
    assert.deepEqual(merges.merges[0].loser_names, ['x', 'y'])
    assert.equal(merges.merges[0].merged_by, 'boss')
    assert.match(merges.merges[0].merged_at, ISO)
    assert.match(merges.merges[0].undo_until, ISO)
    assert.equal((await w.send('POST', '/merges/not-a-uuid/undo')).status, 404)
    assert.equal((await w.send('POST', `/merges/${crypto.randomUUID()}/undo`)).status, 404)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('merge statements move exactly the rows the Postgres statements moved', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const t = w.tenantId
    const survivor = await seedAsset(d, { tenantId: t, hostname: 's' })
    const l1 = await seedAsset(d, { tenantId: t, hostname: 'l1' })
    const l2 = await seedAsset(d, { tenantId: t, hostname: 'l2' })
    const ctx = { userId: w.userId, tenantId: t }
    const run = async (ops: Parameters<typeof mergeOpToStmts>[1][]) => {
      const stmts = ops.flatMap((op) => mergeOpToStmts(d, op, ctx))
      await d.batch(stmts as never)
    }
    // software: the newest inventory's list is kept (moved), the others dropped
    await d.insert(assetSoftware).values([{ assetId: survivor, name: 'old' }, { assetId: l1, name: 'new1' }, { assetId: l1, name: 'new2' }, { assetId: l2, name: 'drop' }])
    await run([{ k: 'keepSoftware', keepAssetId: l1, dropAssetIds: [survivor, l2], survivorId: survivor }])
    assert.deepEqual((await d.select().from(assetSoftware)).map((s) => [s.assetId === survivor, s.name]).sort(), [[true, 'new1'], [true, 'new2']])

    // "seen by": a source both have takes the earliest first and the latest last sighting; the rest move over
    const at = (s: string) => new Date(s)
    await d.insert(assetSources).values([
      { assetId: survivor, tenantId: t, sourceKind: 'agent', sourceRef: 'r1', firstSeen: at('2026-03-01T00:00:00.000Z'), lastSeen: at('2026-06-01T00:00:00.000Z') },
      { assetId: l1, tenantId: t, sourceKind: 'agent', sourceRef: 'r1', firstSeen: at('2026-01-01T00:00:00.000Z'), lastSeen: at('2026-05-01T00:00:00.000Z') },
      { assetId: l2, tenantId: t, sourceKind: 'agent', sourceRef: 'r1', firstSeen: at('2026-02-01T00:00:00.000Z'), lastSeen: at('2026-09-01T00:00:00.000Z') },
      { assetId: l1, tenantId: t, sourceKind: 'scan', sourceRef: '', firstSeen: at('2026-04-01T00:00:00.000Z'), lastSeen: at('2026-04-02T00:00:00.000Z') },
      { assetId: l2, tenantId: t, sourceKind: 'scan', sourceRef: '', firstSeen: at('2026-04-01T00:00:00.000Z'), lastSeen: at('2026-04-03T00:00:00.000Z') },
    ])
    await run([{ k: 'moveSources', loserIds: [l1, l2], survivorId: survivor }])
    const srcs = (await d.select().from(assetSources)).map((s) => [s.assetId === survivor, s.sourceKind, s.firstSeen.toISOString().slice(0, 10)]).sort()
    // the survivor has no scan row: of the two losers' copies the one with the smaller id stays and moves over
    assert.deepEqual(srcs, [[true, 'agent', '2026-01-01'], [true, 'scan', '2026-04-01']])
    assert.equal((await d.select().from(assetSources).where(eq(assetSources.sourceKind, 'agent')))[0]!.lastSeen.toISOString().slice(0, 10), '2026-09-01')

    // identifiers: values the survivor (or an earlier loser row) has are dropped, the rest move
    await d.insert(assetIdentifiers).values([
      { assetId: survivor, tenantId: t, kind: 'serial', value: 'S' }, { assetId: l1, tenantId: t, kind: 'serial', value: 'S' },
      { assetId: l1, tenantId: t, kind: 'uuid', value: 'U' }, { assetId: l2, tenantId: t, kind: 'uuid', value: 'U' }, { assetId: l2, tenantId: t, kind: 'mac', value: 'M' },
    ])
    await run([{ k: 'moveIdentifiers', loserIds: [l1, l2], survivorId: survivor }])
    assert.deepEqual((await d.select().from(assetIdentifiers)).map((i) => [i.assetId === survivor, i.kind, i.value]).sort(), [[true, 'mac', 'M'], [true, 'serial', 'S'], [true, 'uuid', 'U']])

    // alerts: the earliest new-device alert stays open, the others close; findings the survivor has stay behind
    const e1 = await seedEvent(d, { assetId: l1, eventType: 'new_device', timestamp: at('2026-01-01T00:00:00.000Z') })
    const e2 = await seedEvent(d, { assetId: l2, eventType: 'new_device', timestamp: at('2026-02-01T00:00:00.000Z') })
    const es = await seedEvent(d, { assetId: survivor, eventType: 'new_device', timestamp: at('2026-03-01T00:00:00.000Z') })
    await d.insert(cveFindings).values([
      { eventId: es, assetId: survivor, cveId: 'CVE-1', packageName: 'p', packageVersion: '1', severity: 'high' },
      { eventId: e1, assetId: l1, cveId: 'CVE-1', packageName: 'p', packageVersion: '1', severity: 'high' },
      { eventId: e2, assetId: l2, cveId: 'CVE-2', packageName: 'p', packageVersion: '1', severity: 'high' },
    ])
    await run([{ k: 'moveEvents', loserIds: [l1, l2], survivorId: survivor }, { k: 'closeDuplicateNewDevice', survivorId: survivor },
      { k: 'moveFindings', loserIds: [l1, l2], survivorId: survivor }])
    const evs = await d.select().from(events)
    assert.equal(evs.every((e) => e.assetId === survivor), true)
    assert.deepEqual(evs.map((e) => [e.eventId === e1 ? 'e1' : e.eventId === e2 ? 'e2' : 'es', e.status]).sort(), [['e1', 'open'], ['e2', 'resolved'], ['es', 'resolved']])
    const closed = evs.find((e) => e.eventId === e2)!
    assert.equal(closed.resolutionNote, 'Merged: this device already has an earlier new-device alert')
    assert.equal(closed.resolvedAt instanceof Date, true)
    assert.deepEqual((await d.select().from(cveFindings)).map((f) => [f.cveId, f.assetId === survivor]).sort(), [['CVE-1', false], ['CVE-1', true], ['CVE-2', true]].sort())

    // topology: deleted nodes' children go to the surviving node, never a self-parent
    const [ns] = await d.insert(topologyNodes).values({ assetId: survivor, tenantId: t }).returning()
    const [nl] = await d.insert(topologyNodes).values({ assetId: l1, tenantId: t }).returning()
    const [c1] = await d.insert(topologyNodes).values({ assetId: null, tenantId: t, parentNodeId: nl!.nodeId }).returning()
    const [c2] = await d.insert(topologyNodes).values({ assetId: null, tenantId: t, parentNodeId: ns!.nodeId }).returning()
    await run([{ k: 'reparentTopology', deletedNodeIds: [nl!.nodeId], survivorNodeId: ns!.nodeId }, { k: 'deleteTopologyNodes', ids: [nl!.nodeId] }])
    const nodes = await d.select().from(topologyNodes)
    assert.equal(nodes.find((n) => n.nodeId === c1!.nodeId)!.parentNodeId, ns!.nodeId)
    assert.equal(nodes.find((n) => n.nodeId === c2!.nodeId)!.parentNodeId, ns!.nodeId, 'the other parent is left alone')
    assert.equal(nodes.some((n) => n.nodeId === nl!.nodeId), false)
    await run([{ k: 'reparentTopology', deletedNodeIds: [ns!.nodeId], survivorNodeId: null }])
    assert.equal((await d.select().from(topologyNodes).where(eq(topologyNodes.nodeId, c1!.nodeId)))[0]!.parentNodeId, null)

    // the rest of the moves, the audit row and the delete
    await d.insert(assetAddresses).values({ assetId: l1, tenantId: t, ipAddress: '1.1.1.1' })
    await run([{ k: 'moveAddresses', loserIds: [l1, l2], survivorId: survivor }, { k: 'insertAudit', loserId: l1, survivorId: survivor, snapshot: { hostname: 'l1' } },
      { k: 'updateAsset', assetId: survivor, set: { hostname: 'merged', osInfo: { a: 1 } } }, { k: 'deleteAssets', loserIds: [l1, l2] }])
    assert.equal((await d.select().from(assetAddresses))[0]!.assetId, survivor)
    assert.deepEqual((await d.select().from(assets).where(eq(assets.tenantId, t))).map((a) => [a.hostname, a.osInfo]), [['merged', { a: 1 }]])
    const audit = (await d.select().from(auditLogs).where(eq(auditLogs.actionType, 'asset.merge')))[0]!
    assert.deepEqual([audit.targetEntity, audit.previousState, audit.newState], [l1, { hostname: 'l1' }, { survivor_id: survivor }])
  } finally { w.t.close() }
})

test('the remaining handlers: ai-identify, collect-inventory, scan-sbom, job status, rescore, import, findings guard', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    const id = await seedAsset(d, { tenantId: w.tenantId, hostname: 'host', ipAddress: '10.6.6.6' })
    // ai-identify: refused without a key; with one, an id that is not the caller's is a 404
    assert.equal((await w.send('POST', '/ai-identify', { asset_ids: [id] })).status, 503)
    const keyed = testEnv(w.t, { OPENROUTER_API_KEY: 'k' })
    const keyedCall = (path: string, body: unknown) => callApi(keyed, 'POST', `/api/v1/assets${path}`, { headers: w.headers, body })
    assert.equal((await keyedCall('/ai-identify', { asset_ids: [crypto.randomUUID()] })).status, 404)

    // job status: none, then the newest job
    assert.deepEqual(await json(await w.get(`/${id}/inventory-job-status`)), { status: 'none' })
    assert.deepEqual(await json(await w.get(`/${id}/sbom-scan-status`)), { status: 'none' })
    await d.insert(scanResults).values([
      { tenantId: w.tenantId, scanType: 'inventory', subnet: id, status: 'completed', startedAt: ago(2) },
      { tenantId: w.tenantId, scanType: 'inventory', subnet: id, status: 'running', startedAt: ago(1) },
      { tenantId: w.tenantId, scanType: 'sbom', subnet: id, status: 'completed', startedAt: ago(1), networkInfo: { sbom_mode: 'full' } },
    ])
    const inv = await json(await w.get(`/${id}/inventory-job-status`))
    assert.equal(inv.status, 'running')
    assert.match(inv.started_at, ISO)
    assert.equal(inv.completed_at, null)
    assert.equal((await json(await w.get(`/${id}/sbom-scan-status`))).mode, 'full')
    assert.equal((await w.get(`/${crypto.randomUUID()}/sbom-scan-status`)).status, 404)

    // collect-inventory and scan-sbom answer 409 without an agent on the machine
    assert.equal((await w.send('POST', `/${id}/collect-inventory`)).status, 409)
    assert.equal((await w.send('POST', `/${id}/scan-sbom`)).status, 409)
    assert.equal((await w.send('POST', `/${crypto.randomUUID()}/collect-inventory`)).status, 404)
    assert.equal((await w.send('POST', `/${crypto.randomUUID()}/scan-sbom`)).status, 404)
    // an agent on the machine: online decides the wording (a heartbeat within 2 minutes), one job at a time
    const [host] = await d.insert(agents).values({ tenantId: w.tenantId, name: 'host-agent', apiKeyHash: 'h', hostAssetId: id, lastHeartbeat: new Date() }).returning()
    const sbom = await json(await w.send('POST', `/${id}/scan-sbom`))
    assert.equal(sbom.status, 'pending')
    assert.match(sbom.message, /picks it up within 30 seconds/, 'online: the heartbeat is recent')
    await d.update(agents).set({ lastHeartbeat: ago(1) }).where(eq(agents.agentId, host!.agentId))
    const again = await json(await w.send('POST', `/${id}/scan-sbom`))
    assert.match(again.message, /offline/, 'offline: the heartbeat is a day old')
    const pending = await d.select().from(scanResults).where(eq(scanResults.scanType, 'sbom'))
    assert.deepEqual(pending.map((r) => r.status).sort(), ['cancelled', 'completed', 'pending'], 'the earlier pending job was cancelled, the new one is pending')
    await d.update(scanResults).set({ status: 'running', networkInfo: { sbom_mode: 'quick' } }).where(eq(scanResults.scanId, pending.find((r) => r.status === 'pending')!.scanId))
    const busy = await w.send('POST', `/${id}/scan-sbom`)
    assert.equal(busy.status, 409)
    assert.match((await json(busy)).detail, /daily SBOM/)
    const invJob = await w.send('POST', `/${id}/collect-inventory`)
    assert.equal(invJob.status, 202, 'the open job of the status test is running: one at a time')
    assert.match((await json(invJob)).message, /already on its way/)
    await d.delete(scanResults).where(eq(scanResults.scanType, 'inventory'))
    const fresh = await w.send('POST', `/${id}/collect-inventory`)
    assert.equal(fresh.status, 202)
    const freshBody = await json(fresh)
    assert.equal(freshBody.status, 'pending')
    assert.match(freshBody.message, /offline|within a minute/)
    // a phone builds no SBOM
    await d.update(agents).set({ kind: 'mobile' }).where(eq(agents.agentId, host!.agentId))
    assert.equal((await w.send('POST', `/${id}/scan-sbom`)).status, 409)

    // rescore: validation answers; coverage findings need a tenant
    assert.equal((await w.send('POST', '/not-a-uuid/rescore')).status, 400)
    assert.equal((await w.send('POST', `/${crypto.randomUUID()}/rescore`)).status, 404)

    // import: a header-only file and a missing column are refused before any write
    const form = (csv: string) => { const f = new FormData(); f.set('file', new File([csv], 'a.csv')); return f }
    const post = (csv: string) => app_fetch(w, form(csv))
    assert.equal((await post('ip_address\n')).status, 400)
    assert.equal((await post('hostname\nx')).status, 400)
    const bad = await json(await post('ip_address\nnot an ip'))
    assert.deepEqual(bad, { imported: 0, updated: 0, errors: ['Row 2: invalid or missing ip_address'] })
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('POST /assets/import refuses a CSV over 8 MB before reading it', async () => {
  const w = await world()
  try {
    const f = new FormData()
    f.set('file', new File(['ip_address\n' + '10.0.0.1\n'.repeat(950_000)], 'big.csv'))
    const r = await app_fetch(w, f)
    assert.equal(r.status, 413)
    assert.match((await json(r)).detail, /too large/)
  } finally { w.t.close() }
})

async function app_fetch(w: Awaited<ReturnType<typeof world>>, body: FormData): Promise<Response> {
  const app = (await import('../index')).default
  const req = new Request('http://localhost/api/v1/assets/import', { method: 'POST', headers: w.headers, body })
  const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext
  return app.fetch!(req as never, w.env, ctx) as unknown as Promise<Response>
}

test('tenant isolation: another tenant sees none of these assets', async () => {
  const w = await world()
  try {
    const id = await seedAsset(w.t.db, { tenantId: w.otherTenant, hostname: 'theirs' })
    assert.equal((await w.get(`/${id}`)).status, 404)
    assert.equal((await w.get(`/${id}/software`)).status, 404)
    assert.equal((await json(await w.get(''))).total, 0)
    assert.equal((await w.send('PATCH', `/${id}`, { hostname: 'mine now' })).status, 404)
    assert.equal((await w.send('DELETE', `/${id}`)).status, 404)
  } finally { w.t.close() }
})


test('GET assets search with a long term holding _ stays within D1\'s 100 parameters and finds the row', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const a = 'Microsoft_Visual_C++_2015-2022_Redistributable_x64'
    const b = 'srv_prod_db_01_eu_west_1_backup_cluster_node_a_primary'
    await seedAsset(d, { tenantId: w.tenantId, hostname: 'plain', lastScanned: ago(1) })
    await seedAsset(d, { tenantId: w.tenantId, hostname: b, lastScanned: ago(1) })
    await seedAsset(d, { tenantId: w.tenantId, hostname: 'srv-other', model: a, lastScanned: ago(1) })
    for (const [term, want] of [[a, ['srv-other']], [b, [b]], [b.toUpperCase(), [b]]] as const) {
      const res = await w.get(`?search=${encodeURIComponent(term)}`)
      assert.equal(res.status, 200, term)
      assert.deepEqual(names(await json(res)), want, term)
    }
  } finally { w.t.close() }
})

test('scan-sbom and collect-inventory go to the computer agent, never a network agent on the same machine', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const id = await seedAsset(d, { tenantId: w.tenantId, hostname: 'lab-ubuntu', ipAddress: '192.168.36.50' })
    // lab-ubuntu runs both; the network agent checked in last (28 Dec: "a network agent doesn't run SBOM jobs")
    const [host] = await d.insert(agents).values({ tenantId: w.tenantId, name: 'lab-ubuntu', kind: 'host', apiKeyHash: 'h', hostAssetId: id,
      lastHeartbeat: new Date(Date.now() - 20_000) }).returning()
    await d.insert(agents).values({ tenantId: w.tenantId, name: 'Network Agent', kind: 'network', apiKeyHash: 'n', hostAssetId: id,
      lastHeartbeat: new Date() })
    assert.equal((await json(await w.send('POST', `/${id}/scan-sbom`))).status, 'pending')
    assert.equal((await w.send('POST', `/${id}/collect-inventory`)).status, 202)
    const jobs = await d.select().from(scanResults).where(eq(scanResults.subnet, id))
    assert.deepEqual(jobs.map((j) => [j.scanType, j.agentId]).sort(), [['inventory', host!.agentId], ['sbom', host!.agentId]])
  } finally { w.t.close() }
})

test('a machine with only a network agent still answers 409 for scan-sbom and collect-inventory', async () => {
  const w = await world()
  try {
    const d = w.t.db
    const id = await seedAsset(d, { tenantId: w.tenantId, hostname: 'netbox', ipAddress: '10.99.0.30' })
    await d.insert(agents).values({ tenantId: w.tenantId, name: 'Network Agent', kind: 'network', apiKeyHash: 'n', hostAssetId: id, lastHeartbeat: new Date() })
    assert.equal((await w.send('POST', `/${id}/scan-sbom`)).status, 409)
    assert.equal((await w.send('POST', `/${id}/collect-inventory`)).status, 409)
  } finally { w.t.close() }
})
