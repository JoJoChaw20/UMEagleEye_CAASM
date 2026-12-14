// The scan routes (routes/scans.ts) on D1, apart from the ingest (scans.ingest.d1.test.ts). Expected values come from the
// Postgres code of e2e48f7 (`~` regex kinds, IS DISTINCT FROM, array_agg over jsonb_array_elements, count(*)::int, inArray lists).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { agents, assetAddresses, auditLogs, discoverySensors, scanResults, tenants } from '../db/schema.d1'
import { sealCommunities } from '../services/scanSecrets'
import { withoutRouterInterfaces } from '../services/routerInterfaces'
import { knownNetworks, networkTargetErrors } from '../services/scanTargets'

before(() => { mock.method(console, 'log', () => {}) })
after(() => { mock.restoreAll() })

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as Record<string, any>
const KEY = 'agent-key-for-the-test'
const INTEGRATION_KEY = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)))
const sha = async (s: string) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))).map((b) => b.toString(16).padStart(2, '0')).join('')
const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000)

async function world() {
  const t = testDb()
  const env = testEnv(t, { INTEGRATION_KEY })
  const tenantId = await seedTenant(t.db)
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner' })
  const h = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'owner' })
  const root = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const rootH = await authHeaders(env, { userId: root, role: 'superadmin', tenantId: null, username: 'root' })
  const mkAgent = async (over: Partial<typeof agents.$inferInsert> = {}) =>
    (await t.db.insert(agents).values({ tenantId, name: 'pc-01', apiKeyHash: await sha(KEY), lastHeartbeat: new Date(),
      reported: { networks: ['10.0.0.0/24'], settings: {}, capabilities: {}, policy_version: 'v' }, gatewayIp: '10.0.0.5', ...over }).returning())[0]!
  const agent = await mkAgent()
  const agentH = (a = agent) => ({ Authorization: `Bearer ${KEY}`, 'X-Agent-ID': a.agentId })
  const scan = async (over: Partial<typeof scanResults.$inferInsert> = {}) =>
    (await t.db.insert(scanResults).values({ agentId: agent.agentId, tenantId, scanType: 'active', subnet: '10.0.0.0/24', hostsDiscovered: 0, rawResults: [], ...over }).returning())[0]!
  return { t, env, tenantId, userId, h, root, rootH, agent, mkAgent, agentH, scan }
}
type W = Awaited<ReturnType<typeof world>>
const get = (w: W, path: string, headers?: Record<string, string>) => callApi(w.env, 'GET', `/api/v1/scans${path}`, { headers: headers ?? w.h })

// ── the list, with the CIDR kinds ────────────────────────────────────────────────────────────────
test('the scan list pages newest first, counts as a number, hides SBOM and inventory records, and types its fields like Neon', async () => {
  const w = await world()
  try {
    const other = await seedTenant(w.t.db)
    const mk = (over: Partial<typeof scanResults.$inferInsert>) => w.scan(over)
    const a = await mk({ startedAt: ago(50), status: 'completed', completedAt: ago(49), hostsDiscovered: 3, rawResults: [{ ip: '10.0.0.5' }] })
    const b = await mk({ startedAt: ago(40), scanType: 'passive', subnet: 'arp-discovery', status: 'completed', networkInfo: { lan_subnet: '10.0.0.0/24', gateway_ip: '10.0.0.1' } })
    const c = await mk({ startedAt: ago(30), scanType: 'snmp', subnet: 'snmp-crawl', networkInfo: { crawl: { subnets: [{ subnet: '10.9.0.0/24', gateway: null }] } } })
    await mk({ startedAt: ago(20), scanType: 'sbom' }); await mk({ startedAt: ago(10), scanType: 'inventory' })
    await mk({ tenantId: other, startedAt: ago(5) })
    const res = await get(w, '')
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.equal(out.total, 3); assert.equal(typeof out.total, 'number'); assert.equal(out.page, 1); assert.equal(out.page_size, 25)
    assert.deepEqual(out.scans.map((s: any) => s.scanId), [c.scanId, b.scanId, a.scanId])
    const row = out.scans[2]
    assert.match(row.startedAt, ISO); assert.match(row.completedAt, ISO)
    assert.equal(row.kind, 'network'); assert.equal(row.network, '10.0.0.0/24'); assert.equal(row.event_id, null); assert.equal(row.hostsDiscovered, 3)
    assert.ok(!('rawResults' in row), 'the hosts stay out of the list')
    assert.equal(out.scans[1].kind, 'passive'); assert.equal(out.scans[1].network, '10.0.0.0/24'); assert.equal(out.scans[1].gateway, '10.0.0.1')
    assert.deepEqual(out.scans[0].networks_reached, ['10.9.0.0/24'])
    assert.deepEqual(out.scans[1].networkInfo, { lan_subnet: '10.0.0.0/24', gateway_ip: '10.0.0.1' })
    const page2 = await json(await get(w, '?page=2&page_size=2'))
    assert.deepEqual(page2.scans.map((s: any) => s.scanId), [a.scanId]); assert.equal(page2.total, 3)
    // a superadmin sees every tenant, or one by filter
    assert.equal((await json(await get(w, '', w.rootH))).total, 4)
    assert.equal((await json(await get(w, `?tenant_id=${other}`, w.rootH))).total, 1)
  } finally { w.t.close() }
})

test('the kind filter keeps the CIDR rule of the Postgres regex (^[0-9]{1,3}(\\.[0-9]{1,3}){3}/[0-9]{1,2}$, not /32)', async () => {
  const w = await world()
  try {
    const RE = /^[0-9]{1,3}(\.[0-9]{1,3}){3}\/[0-9]{1,2}$/
    const subnets = ['10.0.0.0/24', '10.0.0.5/32', '10.0.0.5', '10.0.0.0/33', '10.0.0.0/', '1000.0.0.0/24', 'arp-discovery', '10.0.0.0/24 ', ' 10.0.0.0/24',
      '10.0.0.0/8', '10.0.0.0/123', '10.0.0..1/24', '10.0.0/24', '10.0.0.0.0/24', '10.0.0.0//24', '.10.0.0.0/24', '10.0.0.0/2a', '10.0.0.a/24', '999.999.999.999/99',
      '1.2.3.4/0', '1.2.3.4/32', '1.2.3.4/320', '10.0.0.0/24/24', '10:0.0.0/24', '10.0.0.0/-1', '1.2.3.4/132']
    for (const [i, subnet] of subnets.entries()) await w.scan({ subnet, startedAt: ago(100 - i) })
    const expectNetwork = subnets.filter((s) => RE.test(s) && !s.endsWith('/32')).sort()
    assert.ok(expectNetwork.length >= 4, String(expectNetwork.length))
    const got = async (kind: string) => (await json(await get(w, `?kind=${kind}&page_size=100`))).scans.map((s: any) => s.subnet).sort()
    assert.deepEqual(await got('network'), expectNetwork)
    assert.deepEqual(await got('host'), subnets.filter((s) => !expectNetwork.includes(s)).sort())
  } finally { w.t.close() }
})

test('the filters: kind passive / snmp / investigation, a trigger NULL is not an investigation, network, status, agent', async () => {
  const w = await world()
  try {
    const second = await w.mkAgent({ name: 'second' })
    const inv = await w.scan({ subnet: '10.0.0.9', networkInfo: { trigger: 'new_device', event_id: 'e', asset_id: 'a', not_before: ago(1).toISOString() } })
    const plainHost = await w.scan({ subnet: '10.0.0.7', networkInfo: null })
    const withInfo = await w.scan({ subnet: '10.0.0.7', networkInfo: { lan_subnet: '10.0.0.0/24' } })
    const pas = await w.scan({ scanType: 'passive', subnet: 'arp-discovery', status: 'completed', networkInfo: { subnet: '10.0.0.0/24' } })
    const pasOther = await w.scan({ scanType: 'passive', subnet: 'arp-discovery', status: 'completed', networkInfo: { lan_subnet: '10.5.0.0/24', subnet: '10.0.0.0/24' } })
    const net = await w.scan({ subnet: '10.0.0.0/24', networkInfo: { lan_subnet: '10.0.0.0/24' }, status: 'failed' })
    const routed = await w.scan({ subnet: '10.7.0.0/24', agentId: second.agentId, networkInfo: { lan_subnet: '10.0.0.0/24' } })
    const crawl = await w.scan({ scanType: 'snmp', subnet: 'snmp-crawl' })
    const ids = async (q: string) => (await json(await get(w, `?${q}&page_size=100`))).scans.map((s: any) => s.scanId).sort()
    assert.deepEqual(await ids('kind=investigation'), [inv.scanId])
    assert.deepEqual(await ids('kind=host'), [plainHost.scanId, withInfo.scanId].sort())
    assert.deepEqual(await ids('kind=passive'), [pas.scanId, pasOther.scanId].sort())
    assert.deepEqual(await ids('kind=snmp'), [crawl.scanId])
    assert.deepEqual(await ids('kind=network'), [net.scanId, routed.scanId].sort())
    assert.deepEqual(await ids('status=failed'), [net.scanId])
    assert.deepEqual(await ids(`agent_id=${second.agentId}`), [routed.scanId])
    // network=10.0.0.0/24: a passive record on its lan/subnet, a full scan of the range, a single-host scan whose lan it is
    assert.deepEqual(await ids('network=10.0.0.0%2F24'), [pas.scanId, net.scanId, withInfo.scanId].sort())
  } finally { w.t.close() }
})

test('listing the scans fails an active scan nobody picked up in 2 hours', async () => {
  const w = await world()
  try {
    const old = await w.scan({ startedAt: ago(125), status: 'pending' })
    const res = await json(await get(w, ''))
    assert.equal(res.scans.find((s: any) => s.scanId === old.scanId).status, 'failed')
    assert.match(res.scans[0].failureReason, /did not pick up this scan within 2 hours/)
  } finally { w.t.close() }
})

// ── networks ─────────────────────────────────────────────────────────────────────────────────────
test('GET /networks summarises each network: agents, last heard, last full scan, hosts of 24 h, open new-device alerts, coverage, discovery', async () => {
  const w = await world()
  try {
    await w.t.db.update(tenants).set({ discoverySensor: true, weeklyNetworkScan: true }).where(eq(tenants.tenantId, w.tenantId))
    const asset = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'x', ipAddress: '10.0.0.40', deviceType: 'workstation' })
    await seedEvent(w.t.db, { assetId: asset, eventType: 'new_device', severity: 'low', details: { ip: '10.0.0.40' } })
    await seedEvent(w.t.db, { assetId: asset, eventType: 'new_device', severity: 'low', details: { ip: '10.0.0.41' }, status: 'resolved' })
    await seedEvent(w.t.db, { assetId: asset, eventType: 'new_device', severity: 'low', details: { ip: '192.168.1.1' } })
    const pas = await w.scan({ scanType: 'passive', subnet: 'arp-discovery', status: 'completed', startedAt: ago(10), networkInfo: { lan_subnet: '10.0.0.0/24', gateway_ip: '10.0.0.1' },
      hostsDiscovered: 3, rawResults: [{ ip: '10.0.0.5' }, { ip: '10.0.0.6' }, { ip: '10.0.0.5' }, { hostname: 'noip' }, { ip: '172.16.0.1' }] })
    const full = await w.scan({ subnet: '10.0.0.0/24', status: 'completed', startedAt: ago(60), completedAt: ago(55), hostsDiscovered: 9, networkInfo: { lan_subnet: '10.0.0.0/24' },
      rawResults: [{ ip: '10.0.0.7' }] })
    await w.scan({ subnet: '10.0.0.0/24', status: 'completed', startedAt: ago(60 * 30), rawResults: [{ ip: '10.0.0.200' }] })   // over a day old: not in hosts_24h
    await w.scan({ scanType: 'sbom', startedAt: ago(5), rawResults: [{ ip: '10.0.0.222' }] })
    await w.scan({ scanType: 'passive', subnet: 'arp-discovery', status: 'completed', startedAt: ago(60 * 24 * 40), networkInfo: { lan_subnet: '10.9.0.0/24' } })   // older than 30 days
    const res = await get(w, '/networks')
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.equal(out.days, 30)
    assert.deepEqual(out.discovery, { on: true, weekly_scan: true })
    assert.equal(out.networks.length, 1)
    const n = out.networks[0]
    assert.equal(n.subnet, '10.0.0.0/24')
    assert.equal(n.hosts_24h, 3, '10.0.0.5, .6 and .7 (a duplicate, a host without an address and another range are not counted)')
    assert.equal(n.new_devices, 1)
    assert.equal(n.last_heard_scan_id, pas.scanId); assert.match(n.last_heard_at, ISO)
    assert.deepEqual({ scan_id: n.last_full_scan.scan_id, hosts: n.last_full_scan.hosts }, { scan_id: full.scanId, hosts: 9 })
    assert.equal(n.gateway, '10.0.0.1')
    assert.deepEqual(n.agent_ids, [w.agent.agentId])
    assert.equal(typeof n.unmanaged_hosts, 'number'); assert.equal(n.unmanaged_hosts, 1)
    assert.ok(n.coverage && typeof n.coverage === 'object')
    assert.ok(n.discovery && 'candidates' in n.discovery)
    assert.deepEqual(out.crawls, [])
    // the sensor was chosen on the way (discovery on, an agent that could do it)
    assert.equal((await w.t.db.select().from(discoverySensors)).length, 1)
    // a superadmin without a tenant filter: every network, no coverage
    const all = await json(await get(w, '/networks', w.rootH))
    assert.ok(Array.isArray(all.networks) && Array.isArray(all.crawls))
    assert.equal(all.networks[0].coverage, undefined)
  } finally { w.t.close() }
})

test('PUT /networks/sensor chooses a network\'s sensor, audited, and refuses what it must', async () => {
  const w = await world()
  try {
    await w.t.db.update(tenants).set({ discoverySensor: true }).where(eq(tenants.tenantId, w.tenantId))
    const put = (body: unknown, h = w.h) => callApi(w.env, 'PUT', '/api/v1/scans/networks/sensor', { headers: h, body })
    await get(w, '/networks')       // chooses the sensors
    assert.equal((await put({ network: '10.0.0.0/24', agent_id: 'bad' })).status, 400)
    assert.equal((await put({ network: '10.0.0.0/24', agent_id: '00000000-0000-4000-8000-000000000000' })).status, 400)
    const other = await w.mkAgent({ name: 'elsewhere', reported: { networks: ['10.5.0.0/24'], settings: {}, capabilities: {}, policy_version: 'v' }, gatewayIp: '10.5.0.5' })
    assert.equal((await put({ network: '10.0.0.0/24', agent_id: other.agentId })).status, 400)
    const second = await w.mkAgent({ name: 'second' })
    const ok = await put({ network: '10.0.0.0/24', agent_id: second.agentId })
    assert.equal(ok.status, 200)
    assert.deepEqual(await json(ok), { network: '10.0.0.0/24', agent_id: second.agentId, chosen: 'manual' })
    const back = await json(await put({ network: '10.0.0.0/24', agent_id: null }))
    assert.equal(back.chosen, 'auto')
    assert.equal((await put({ network: '10.77.0.0/24', agent_id: null })).status, 404)
    const audit = (await w.t.db.select().from(auditLogs)).filter((a) => a.actionType === 'discovery.sensor')
    assert.equal(audit.length, 2); assert.deepEqual(audit[0]!.newState, { agent_id: second.agentId, chosen: 'manual' })
    await w.t.db.update(agents).set({ policy: { scanner: false } }).where(eq(agents.agentId, second.agentId))
    assert.equal((await put({ network: '10.0.0.0/24', agent_id: second.agentId })).status, 409)
  } finally { w.t.close() }
})

// ── one record's hosts, compare, status, cancel ──────────────────────────────────────────────────
test('GET /:scanId/hosts shows each host with the asset it became, by address and by past address; 4,096 hosts stay a few statements', async () => {
  const w = await world()
  try {
    const known = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'known', ipAddress: '10.0.0.5', inMyAssets: true })
    const moved = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'moved', ipAddress: '10.0.0.99' })
    await w.t.db.insert(assetAddresses).values({ assetId: moved, tenantId: w.tenantId, networkKey: '10.0.0.0/24', ipAddress: '10.0.0.6', macAddress: null })
    const s = await w.scan({ status: 'completed', completedAt: new Date(), rawResults: [{ ip: '10.0.0.5', hostname: 'k' }, { ip: '10.0.0.6' }, { ip: '10.0.0.7' }, { hostname: 'noip' }],
      networkInfo: { lan_subnet: '10.0.0.0/24', gateway_ip: '10.0.0.1' } })
    const res = await get(w, `/${s.scanId}/hosts`)
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.equal(out.scan.scan_id, s.scanId); assert.equal(out.scan.kind, 'network'); assert.match(out.scan.started_at, ISO); assert.match(out.scan.completed_at, ISO)
    assert.equal(out.scan.network, '10.0.0.0/24'); assert.equal(out.scan.gateway, '10.0.0.1')
    assert.deepEqual(out.hosts[0].asset, { asset_id: known, hostname: 'known', in_my_assets: true })
    assert.equal(typeof out.hosts[0].asset.in_my_assets, 'boolean')
    assert.equal(out.hosts[1].asset.asset_id, moved)
    assert.equal(out.hosts[2].asset, null); assert.equal(out.hosts[3].asset, null)
    assert.equal((await get(w, '/not-a-uuid/hosts')).status, 404)
    assert.equal((await get(w, '/00000000-0000-4000-8000-000000000000/hosts')).status, 404)
    const foreign = await seedTenant(w.t.db)
    const fs = await w.scan({ tenantId: foreign })
    assert.equal((await get(w, `/${fs.scanId}/hosts`)).status, 404)
    assert.equal((await get(w, `/${fs.scanId}/hosts`, w.rootH)).status, 200)
    // the largest record: 4,096 addresses, the lookups are one parameter each
    const big = await w.scan({ status: 'completed', rawResults: Array.from({ length: 4096 }, (_, i) => ({ ip: `10.1.${i >> 8}.${i & 255}` })) })
    const from = w.t.stats.statements
    const bigRes = await json(await get(w, `/${big.scanId}/hosts`))
    assert.equal(bigRes.hosts.length, 4096)
    assert.ok(w.t.stats.statements - from < 5)
  } finally { w.t.close() }
})

test('GET /compare lines up active and passive hosts; /status and /:scanId/cancel behave as before', async () => {
  const w = await world()
  try {
    await w.scan({ status: 'completed', startedAt: ago(20), rawResults: [{ ip: '10.0.0.5', hostname: 'pc', mac: 'aa:bb:cc:00:00:05', ports: [{ port: 22, protocol: 'tcp', service: 'ssh' }], os: { name: 'linux' } }] })
    await w.scan({ scanType: 'passive', status: 'completed', startedAt: ago(10), rawResults: [{ ip: '10.0.0.5', hostname: 'pc', mac: 'AA-BB-CC-00-00-05' }, { ip: '10.0.0.6' }] })
    await w.scan({ scanType: 'sbom', status: 'completed', rawResults: [{ ip: '10.0.0.5' }] })
    const out = await json(await get(w, '/compare'))
    assert.equal(out.total_overlap, 1); assert.equal(out.passive_only_count, 1); assert.equal(out.active_only_count, 0)
    assert.equal(out.overlap[0].delta.hostname_match, true); assert.equal(out.overlap[0].delta.mac_match, true)
    assert.match(out.overlap[0].active.scanned_at, ISO)
    assert.equal((await json(await get(w, '/compare', w.rootH))).total_overlap, 1)
    // status
    const s = await w.scan({ status: 'pending' })
    const st = await json(await get(w, `/status/${s.scanId}`))
    assert.equal(st.scanId, s.scanId); assert.match(st.startedAt, ISO); assert.deepEqual(st.rawResults, [])
    assert.equal((await get(w, '/status/00000000-0000-4000-8000-000000000000')).status, 404)
    // cancel: an SBOM scan only
    const sbom = await w.scan({ scanType: 'sbom', status: 'running' })
    const cancel = (id: string) => callApi(w.env, 'POST', `/api/v1/scans/${id}/cancel`, { headers: w.h })
    assert.equal((await cancel(s.scanId)).status, 404)
    const done = await cancel(sbom.scanId)
    assert.equal(done.status, 200); assert.deepEqual(await json(done), { scan_id: sbom.scanId, status: 'cancelled' })
    const row = (await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, sbom.scanId)))[0]!
    assert.equal(row.status, 'cancelled'); assert.equal(row.failureReason, 'Cancelled by user'); assert.ok(row.completedAt instanceof Date)
    assert.equal((await cancel(sbom.scanId)).status, 409)
  } finally { w.t.close() }
})

// ── starting scans, the agent's calls ────────────────────────────────────────────────────────────
test('POST /active queues a scan for the right agent once; /route says which; refusals are 400/404/409', async () => {
  const w = await world()
  try {
    const post = (body: unknown) => callApi(w.env, 'POST', '/api/v1/scans/active', { headers: w.h, body })
    const route = await json(await get(w, '/route?subnet=10.0.0.0%2F24'))
    assert.equal(route.agent_id, w.agent.agentId)
    assert.equal((await get(w, '/route?subnet=nope')).status, 400)
    assert.equal((await post({ subnet: 'bad' })).status, 400)
    const first = await post({ subnet: '10.0.0.0/24' })
    assert.equal(first.status, 202)
    const made = await json(first)
    assert.equal(made.status, 'pending'); assert.equal(made.scan_type, 'active'); assert.equal(made.message, 'Scan dispatched to agent')
    const row = (await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, made.scan_id)))[0]!
    assert.deepEqual({ a: row.agentId, t: row.tenantId, s: row.subnet, n: row.hostsDiscovered, r: row.rawResults }, { a: w.agent.agentId, t: w.tenantId, s: '10.0.0.0/24', n: 0, r: [] })
    const again = await post({ subnet: '10.0.0.0/24', agent_id: w.agent.agentId })
    assert.equal(again.status, 202); assert.equal((await json(again)).message, 'This scan is already queued for that agent')
    assert.equal((await w.t.db.select().from(scanResults)).length, 1)
    // an investigation waiting for the same address does not count as "the same scan"
    await w.t.db.insert(scanResults).values({ agentId: w.agent.agentId, tenantId: w.tenantId, scanType: 'active', subnet: '10.0.0.8', status: 'pending', networkInfo: { trigger: 'new_device' } })
    const third = await json(await post({ subnet: '10.0.0.8', agent_id: w.agent.agentId }))
    assert.equal(third.message, 'Scan dispatched to agent')
    // passive: the agent that listens (policy), the record named arp-discovery
    await w.t.db.update(agents).set({ policy: { passive: true } }).where(eq(agents.agentId, w.agent.agentId))
    const passive = await json(await post({ scan_type: 'passive', agent_id: w.agent.agentId }))
    assert.equal(passive.scan_type, 'passive')
    assert.equal((await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, passive.scan_id)))[0]!.subnet, 'arp-discovery')
    // unknown agent, network agent
    assert.equal((await post({ subnet: '10.0.0.0/24', agent_id: '00000000-0000-4000-8000-000000000000' })).status, 404)
    const net = await w.mkAgent({ kind: 'network', name: 'net' })
    assert.equal((await post({ subnet: '10.0.0.0/24', agent_id: net.agentId })).status, 409)
    assert.equal((await post({ subnet: '10.200.0.0/24' })).status, 409)
  } finally { w.t.close() }
})

test('the agent\'s calls: GET /pending, start, reset, fail, with their credentials', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    assert.equal((await get(w, '/pending', {})).status, 401)
    assert.equal((await get(w, '/pending', { Authorization: `Bearer ${KEY}` })).status, 400)
    assert.equal((await get(w, '/pending', { Authorization: 'Bearer wrong', 'X-Agent-ID': w.agent.agentId })).status, 401)
    const job = await w.scan({ status: 'pending' })
    const pend = await json(await get(w, '/pending', w.agentH()))
    assert.deepEqual(pend.scans.map((s: any) => s.scanId), [job.scanId], 'camelCase keys: the rows as the agent has always had them')
    assert.match(pend.scans[0].startedAt, ISO); assert.deepEqual(pend.scans[0].rawResults, [])
    assert.equal((await w.t.db.select().from(agents).where(eq(agents.agentId, w.agent.agentId)))[0]!.status, 'online')
    // start: only its own pending job
    const start = (id: string, h = w.agentH()) => callApi(w.env, 'POST', `/api/v1/scans/${id}/start`, { headers: h })
    assert.equal((await start(job.scanId, { Authorization: 'Bearer nope', 'X-Agent-ID': w.agent.agentId })).status, 401)
    assert.deepEqual(await json(await start(job.scanId)), { ok: true })
    assert.equal((await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, job.scanId)))[0]!.status, 'running')
    // reset: its running active scans fail, an investigation records the failure
    const asset = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'n', ipAddress: '10.0.0.9' })
    const ev = await seedEvent(w.t.db, { assetId: asset, eventType: 'new_device', severity: 'low', details: { ip: '10.0.0.9' } })
    await w.scan({ status: 'running', subnet: '10.0.0.9', networkInfo: { trigger: 'new_device', event_id: ev, asset_id: asset, not_before: ago(5).toISOString() } })
    const reset = await callApi(w.env, 'POST', '/api/v1/scans/agent-reset', { headers: w.agentH() })
    assert.deepEqual(await json(reset), { interrupted: 2 })
    const failedRows = await w.t.db.select().from(scanResults).where(eq(scanResults.status, 'failed'))
    assert.equal(failedRows.length, 2); assert.ok(failedRows.every((f) => /Interrupted/.test(f.failureReason!)))
    assert.equal((await callApi(w.env, 'POST', '/api/v1/scans/agent-reset', { headers: {} })).status, 401)
    // fail: only its own job, only while pending or running
    const j2 = await w.scan({ status: 'running' })
    const fail = (body: unknown, h: Record<string, string> = { Authorization: `Bearer ${KEY}` }) => callApi(w.env, 'POST', '/api/v1/scans/fail', { headers: h, body })
    assert.equal((await fail({ agent_id: w.agent.agentId, scan_id: j2.scanId }, {})).status, 401)
    assert.equal((await fail({ scan_id: j2.scanId })).status, 400)
    assert.equal((await fail({ agent_id: '00000000-0000-4000-8000-000000000000', scan_id: j2.scanId })).status, 401)
    assert.equal((await fail({ agent_id: w.agent.agentId, scan_id: j2.scanId, reason: 'x'.repeat(2000) })).status, 200)
    const f2 = (await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, j2.scanId)))[0]!
    assert.equal(f2.status, 'failed'); assert.equal(f2.failureReason!.length, 1000)
    const inv2 = await w.scan({ status: 'pending', subnet: '10.0.0.9', networkInfo: { trigger: 'new_device', event_id: ev, asset_id: asset, not_before: ago(5).toISOString() } })
    await fail({ agent_id: w.agent.agentId, scan_id: inv2.scanId, reason: 'nmap missing' })
    const details = JSON.parse((w.t.raw.prepare('SELECT details FROM events WHERE event_id = ?').get(ev) as { details: string }).details)
    assert.equal(details.investigation.reason, 'nmap missing')
  } finally { errors.restore(); w.t.close() }
})

test('POST /drift-audit runs the audit and the hygiene runs and answers their counts', async () => {
  const w = await world()
  try {
    const res = await callApi(w.env, 'POST', '/api/v1/scans/drift-audit', { headers: w.h })
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.equal(out.message, 'Drift audit complete')
    for (const k of ['drift_events_generated', 'cve_alerts_closed', 'new_device_alerts_closed']) assert.equal(typeof out[k], 'number')
  } finally { w.t.close() }
})

// ── secrets ──────────────────────────────────────────────────────────────────────────────────────
test('scan secrets are never returned in list responses', async () => {
  const w = await world()
  try {
    const SECRET = 'community-xyz-9731'
    const sealed = await sealCommunities([SECRET, 'second-secret-4410'], INTEGRATION_KEY)
    await w.t.db.update(tenants).set({ snmpCommunities: sealed, discoverySensor: true }).where(eq(tenants.tenantId, w.tenantId))
    const job = await w.scan({ status: 'pending', startedAt: new Date() })
    await w.scan({ status: 'completed', scanType: 'passive', subnet: 'arp-discovery', networkInfo: { lan_subnet: '10.0.0.0/24' } })
    for (const path of ['', '?kind=network', '/networks', `/${job.scanId}/hosts`, `/status/${job.scanId}`, '/compare', '/route?subnet=10.0.0.0%2F24']) {
      for (const h of [w.h, w.rootH]) {
        const text = await (await get(w, path, h)).text()
        assert.ok(!text.includes(SECRET) && !text.includes('second-secret') && !text.includes('snmp_communities') && !text.includes(sealed!), `GET /scans${path} shows a secret`)
      }
    }
    const started = await (await callApi(w.env, 'POST', '/api/v1/scans/active', { headers: w.h, body: { subnet: '10.0.0.0/24' } })).text()
    assert.ok(!started.includes(SECRET))
    // only the agent's own job poll carries them, for an active job, opened from the sealed value
    const pend = await json(await get(w, '/pending', w.agentH()))
    assert.deepEqual(pend.scans.find((s: any) => s.scanId === job.scanId).snmp_communities, [SECRET, 'second-secret-4410'])
    const stored = (w.t.raw.prepare('SELECT raw_results, network_info FROM scan_results').all() as Record<string, string>[]).map((r) => JSON.stringify(r)).join('')
    assert.ok(!stored.includes(SECRET), 'a job row never stores them')
  } finally { w.t.close() }
})

// ── the small services ───────────────────────────────────────────────────────────────────────────
test('withoutRouterInterfaces leaves out the polled devices\' own interface addresses, over 100 of them too', async () => {
  const w = await world()
  try {
    const addresses = Array.from({ length: 150 }, (_, i) => ({ ip: `10.50.${i}.1`, prefix: 24 }))
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'core', ipAddress: '10.50.0.1', deviceType: 'network', networkDevice: { addresses } })
    const hosts = [...addresses.map((a) => ({ ip: a.ip })), { ip: '10.60.0.5' }]
    const out = await withoutRouterInterfaces(w.t.db, w.tenantId, hosts)
    assert.equal(out.skipped, 149, 'its own polled address stays (it is the device itself)')
    assert.equal(out.hosts.length, 2)
    assert.deepEqual((await withoutRouterInterfaces(w.t.db, await seedTenant(w.t.db), hosts)).skipped, 0)
  } finally { w.t.close() }
})

test('knownNetworks and networkTargetErrors read the tenant\'s agents', async () => {
  const w = await world()
  try {
    assert.deepEqual(await knownNetworks(w.t.db, null), [])
    assert.deepEqual(await knownNetworks(w.t.db, w.tenantId), ['10.0.0.0/24'])
    assert.deepEqual(await networkTargetErrors(w.t.db, w.tenantId, {}), [])
    assert.deepEqual(await networkTargetErrors(w.t.db, w.tenantId, { network_seeds: ['10.0.0.1'], network_ranges: ['10.0.0.0/24'] }), [])
    const errs = await networkTargetErrors(w.t.db, w.tenantId, { network_seeds: ['8.8.8.8'] })
    assert.equal(errs.length, 1); assert.match(errs[0]!, /^network_seeds: /)
  } finally { w.t.close() }
})
