// The network routes (routes/network.ts) on D1. Expected values come from the Postgres code of e2e48f7
// (multi-row ON CONFLICT upserts, UPDATE ... FROM (VALUES ...), `|| ::jsonb`, now() - make_interval, inArray lists).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { agents, assetIdentifiers, assetSources, assets, auditLogs, events, networkLinks, publicAddresses, scanResults } from '../db/schema.d1'

before(() => { mock.method(console, 'log', () => {}) })
after(() => { mock.restoreAll() })

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as Record<string, any>
const KEY = 'network-agent-key-for-the-test'
const sha = async (s: string) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))).map((b) => b.toString(16).padStart(2, '0')).join('')
const ago = (days: number) => new Date(Date.now() - days * 86400_000)
type T = ReturnType<typeof testDb>

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner' })
  const h = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'owner' })
  const root = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const rootH = await authHeaders(env, { userId: root, role: 'superadmin', tenantId: null, username: 'root' })
  const mkAgent = async (over: Partial<typeof agents.$inferInsert> = {}) =>
    (await t.db.insert(agents).values({ tenantId, name: 'net-agent', kind: 'network', apiKeyHash: await sha(KEY), ...over }).returning())[0]!
  const agent = await mkAgent()
  const agentH = (a = agent) => ({ Authorization: `Bearer ${KEY}`, 'X-Agent-ID': a.agentId })
  return { t, env, tenantId, userId, h, root, rootH, agent, mkAgent, agentH }
}
type W = Awaited<ReturnType<typeof world>>
const post = (w: W, body: unknown, headers?: Record<string, string>) => callApi(w.env, 'POST', '/api/v1/network/topology', { body, headers: headers ?? w.agentH() })

const device = (label: string, address: string, over: Record<string, unknown> = {}) => ({
  address, name: label, label, descr: 'a router', os: 'IOS', version: '15.2', vendor: 'Cisco', object_id: '1.3.6.1', uptime_seconds: 1234,
  found_via: 'seed', bridge_mac: null, interfaces: [{ index: 1, name: 'Gi1', mac: 'a4:bb:cc:00:00:01', up: true, trunk: false, vlan: 10 }],
  addresses: [{ ip: address, prefix: 24, network: null, if_index: 1 }], vlans: [10, 20], notes: ['a note'], errors: [], ...over,
})

test('the crawl upload refuses missing, wrong, host-kind and retired credentials', async () => {
  const w = await world()
  try {
    const body = { devices: [], links: [], hosts: [] }
    assert.equal((await post(w, body, {})).status, 401)
    assert.equal((await post(w, body, { Authorization: 'Bearer wrong', 'X-Agent-ID': w.agent.agentId })).status, 401)
    assert.equal((await post(w, body, { Authorization: `Bearer ${KEY}`, 'X-Agent-ID': 'not-a-uuid' })).status, 401)
    const host = await w.mkAgent({ kind: 'host', name: 'pc' })
    assert.equal((await post(w, body, w.agentH(host))).status, 403)
    const retired = await w.mkAgent({ retiredAt: new Date() })
    assert.equal((await post(w, body, w.agentH(retired))).status, 401)
    assert.equal((await post(w, { devices: 'x' })).status, 400)
  } finally { w.t.close() }
})

test('a crawl stores each device on its asset, the cables, the locations, the summary, and links the agent to its machine', async () => {
  const w = await world()
  try {
    const router = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'router-1', ipAddress: '10.0.0.1', deviceType: 'network' })
    const sw = await seedAsset(w.t.db, { tenantId: w.tenantId, ipAddress: '10.0.0.2', macAddress: 'a4:bb:cc:00:00:02', deviceType: 'network' })
    const pc = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'pc-1', ipAddress: '10.0.0.50', macAddress: 'a4:bb:cc:00:00:50' })
    const mac2 = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'by-mac', ipAddress: '10.0.9.9', macAddress: 'a4:bb:cc:00:00:60' })
    const nameless = await seedAsset(w.t.db, { tenantId: w.tenantId, ipAddress: '10.0.0.77', macAddress: 'a4:bb:cc:00:00:77', source: 'scan_passive' })
    await seedEvent(w.t.db, { assetId: nameless, eventType: 'new_device', severity: 'low' })
    const [scan] = await w.t.db.insert(scanResults).values({ agentId: w.agent.agentId, tenantId: w.tenantId, scanType: 'snmp', subnet: 'snmp-crawl', status: 'running',
      hostsDiscovered: 0, rawResults: [], networkInfo: { trigger: 'manual' } }).returning()
    const body = {
      scan_id: scan!.scanId,
      devices: [device('router-1', '10.0.0.1'), device('sw-1', '10.0.0.2', { interfaces: [{ index: 1, name: 'Gi1', mac: 'a4:bb:cc:00:00:02', up: true }], addresses: [] }), device('ghost', '10.9.9.9', { interfaces: [], addresses: [] })],
      links: [
        { a: { device: 'sw-1', port: 'Gi0/1' }, b: { device: 'router-1', port: 'Gi1' }, protocols: ['lldp'] },
        { a: { device: 'router-1', port: 'Gi1' }, b: { device: 'sw-1', port: 'Gi0/1' }, protocols: ['cdp'] },
        { a: { device: 'sw-1', port: 'Gi0/2' }, b: { device: 'ghost', port: 'e0' }, protocols: ['lldp'] },
      ],
      hosts: [
        { ip: '10.0.0.50', mac: 'a4:bb:cc:00:00:50', vlan: 10, interface: 'Gi1.10', seen_by: ['router-1'], device: null,
          location: { switch: 'sw-1', port: 'Gi0/5', vlan: 10, ambiguous: false } },
        { ip: '10.0.0.51', mac: 'a4:bb:cc:00:00:60', vlan: null, interface: '', seen_by: [], device: null, location: null },   // matched by MAC
        { ip: '10.0.0.1', mac: 'a4:bb:cc:00:00:01', vlan: 10, interface: 'Gi1', seen_by: ['router-1'], device: 'router-1', location: null },   // a polled device: no location
        { ip: '10.0.0.222', mac: 'a4:bb:cc:00:02:22', vlan: 10, interface: 'Gi1', seen_by: ['router-1'], device: null, location: null },       // unknown
      ],
      stats: { seconds: 3.5, requests: 40, bytes_received: 9000, unreachable: [{ address: '10.9.9.9', error: 'timeout' }], skipped: 2 },
      self: { ip: '10.0.0.77', mac: 'a4:bb:cc:00:00:77', hostname: 'netagent-host' },
    }
    const res = await post(w, body)
    assert.equal(res.status, 200)
    assert.deepEqual(await json(res), { devices: 3, devices_matched: 2, links: 2, locations: 2, located_on_ports: 1 })

    // the device record on the asset
    const r = (await w.t.db.select().from(assets).where(eq(assets.assetId, router)))[0]!
    const nd = r.networkDevice as Record<string, any>
    assert.equal(nd.label, 'router-1'); assert.equal(nd.vendor, 'Cisco'); assert.equal(nd.agent_id, w.agent.agentId); assert.match(nd.seen_at, ISO)
    assert.deepEqual(nd.vlans, [10, 20]); assert.deepEqual(nd.notes, ['a note']); assert.equal(nd.interfaces.length, 1); assert.equal(nd.uptime_seconds, 1234)
    assert.equal(nd.descr, 'a router'); assert.equal(nd.bridge_mac, null)
    assert.ok(r.updatedAt instanceof Date)
    assert.ok((await w.t.db.select().from(assets).where(eq(assets.assetId, sw)))[0]!.networkDevice, 'matched by an interface MAC')

    // cables: one per pair, protocols merged and sorted, asset ids where the device is known
    const links = await w.t.db.select().from(networkLinks)
    assert.equal(links.length, 2)
    const l1 = links.find((l) => l.bName === 'sw-1' || l.aName === 'sw-1' && l.bName === 'router-1' || l.aName === 'router-1')!
    assert.deepEqual(l1.protocols, ['cdp', 'lldp'])
    assert.ok(l1.firstSeen instanceof Date && l1.lastSeen instanceof Date)
    const ghost = links.find((l) => l.bName === 'ghost' || l.aName === 'ghost')!
    assert.equal(ghost.aAssetId === null || ghost.bAssetId === null, true)
    assert.equal(l1.agentId, w.agent.agentId)
    assert.ok(l1.aAssetId === router || l1.aAssetId === sw)

    // locations on the matched hosts
    const loc = (await w.t.db.select().from(assets).where(eq(assets.assetId, pc)))[0]!.networkLocation as Record<string, any>
    assert.deepEqual({ ...loc, seen_at: undefined }, { switch: 'sw-1', switch_asset_id: sw, port: 'Gi0/5', vlan: 10, ambiguous: false, router: 'router-1',
      interface: 'Gi1.10', agent_id: w.agent.agentId, seen_at: undefined })
    assert.match(loc.seen_at, ISO)
    const loc2 = (await w.t.db.select().from(assets).where(eq(assets.assetId, mac2)))[0]!.networkLocation as Record<string, any>
    assert.equal(loc2.port, null); assert.equal(loc2.switch, null)
    assert.equal((await w.t.db.select().from(assets).where(eq(assets.assetId, router)))[0]!.networkLocation, null, 'a polled device has no location')

    // the summary merged into the job's network_info (trigger kept)
    const info = (await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, scan!.scanId)))[0]!.networkInfo as Record<string, any>
    assert.equal(info.trigger, 'manual')
    assert.deepEqual({ ...info.crawl, notes: undefined, subnets: undefined }, { devices: 3, links: 2, addresses: 4, located: 1, subnets: undefined, notes: undefined,
      unreachable: [{ address: '10.9.9.9', error: 'timeout' }], skipped: 2, seconds: 3.5, requests: 40, bytes_received: 9000 })
    assert.deepEqual(info.crawl.notes.slice(0, 2), ['router-1: a note', 'sw-1: a note'])
    assert.ok(Array.isArray(info.crawl.subnets))

    // the agent's own machine: bound, its MAC kept as an identifier, its name filling the empty hostname, its alert closed
    assert.equal((await w.t.db.select().from(agents).where(eq(agents.agentId, w.agent.agentId)))[0]!.hostAssetId, nameless)
    assert.equal((await w.t.db.select().from(assets).where(eq(assets.assetId, nameless)))[0]!.hostname, 'netagent-host')
    const ids = await w.t.db.select().from(assetIdentifiers).where(eq(assetIdentifiers.assetId, nameless))
    assert.deepEqual(ids.map((i) => [i.kind, i.value, i.source]), [['mac', 'a4:bb:cc:00:00:77', 'agent']])
    const src = await w.t.db.select().from(assetSources).where(eq(assetSources.assetId, nameless))
    assert.equal(src.length, 1); assert.equal(src[0]!.sourceKind, 'agent')
    const alert = (await w.t.db.select().from(events).where(eq(events.assetId, nameless)))[0]!
    assert.notEqual(alert.status, 'open', 'a managed device\'s new-device alert closes')

    // seen again: last_seen moves on, first_seen stays, the asset ids stay (COALESCE), protocols follow the new crawl
    const first = links.find((l) => l.linkId === l1.linkId)!
    await new Promise((r) => setTimeout(r, 15))
    const again = { ...body, links: [{ a: { device: 'sw-1', port: 'Gi0/1' }, b: { device: 'router-1', port: 'Gi1' }, protocols: ['lldp'] }] }
    assert.equal((await post(w, again)).status, 200)
    const after = (await w.t.db.select().from(networkLinks)).find((l) => l.linkId === first.linkId)!
    assert.equal(after.firstSeen.toISOString(), first.firstSeen.toISOString())
    assert.ok(after.lastSeen.getTime() > first.lastSeen.getTime())
    assert.deepEqual(after.protocols, ['lldp'])
    assert.equal(after.aAssetId, first.aAssetId)
    assert.equal((await w.t.db.select().from(networkLinks)).length, 2)
  } finally { w.t.close() }
})

test('a crawl of the largest size (500 devices, 5,000 cables, 50,000 hosts, 25,000 of them known) stays far under 1000 statements', async () => {
  const w = await world()
  try {
    const N = 25000
    w.t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, ip_address, mac_address)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
      SELECT ?, 'h' || i, '10.' || (i / 65536) || '.' || ((i / 256) % 256) || '.' || (i % 256), printf('a4:bb:cc:%02x:%02x:%02x', i / 65536, (i / 256) % 256, i % 256) FROM n`).run(N, w.tenantId)
    const ip = (i: number) => `10.${i >> 16}.${(i >> 8) & 255}.${i & 255}`
    const macOf = (i: number) => `a4:bb:cc:${(i >> 16).toString(16).padStart(2, '0')}:${((i >> 8) & 255).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}`
    const devices = Array.from({ length: 500 }, (_, i) => device(`dev${i}`, ip(i), {
      interfaces: i === 0 ? Array.from({ length: 2000 }, (_, k) => ({ index: k, name: `Gi${k}`, alias: 'x'.repeat(40), mac: macOf(40000 + k), up: true, trunk: false, vlan: 10 }))
        : [{ index: 1, name: 'Gi1', mac: macOf(i), up: true }],
      addresses: i === 0 ? Array.from({ length: 1000 }, (_, k) => ({ ip: `172.16.${k >> 8}.${k & 255}`, prefix: 24, network: null, if_index: 1 })) : [{ ip: ip(i), prefix: 24, network: null, if_index: 1 }],
      vlans: i === 0 ? Array.from({ length: 4096 }, (_, k) => k) : [10],
    }))
    const links = Array.from({ length: 5000 }, (_, i) => ({ a: { device: `dev${i % 500}`, port: `Gi0/${i}` }, b: { device: `dev${(i * 7 + 1) % 500}`, port: `Gi1/${i}` }, protocols: ['lldp'] }))
    const hosts = Array.from({ length: 50000 }, (_, i) => ({ ip: ip(i), mac: i % 2 ? macOf(i) : 'a4:bb:cc:ff:00:00', vlan: 10, interface: 'Gi1.10', seen_by: ['dev1'], device: null,
      location: { switch: `dev${i % 500}`, port: `Gi0/${i % 48}`, vlan: 10, ambiguous: false } }))
    const from = w.t.stats.statements
    const res = await post(w, { devices, links, hosts })
    const used = w.t.stats.statements - from
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.equal(out.devices, 500); assert.equal(out.links, 5000); assert.equal(out.devices_matched, 500)
    assert.equal(out.locations, 24500, 'the known hosts that are not polled devices (500 are devices)')
    process.stdout.write(`# CRAWL 500 devices / 5000 links / 50000 hosts: ${used} statements\n`)
    assert.ok(used < 1000, `${used} statements for the whole request`)
    assert.ok(used < 300, `${used} statements`)
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM network_links').get() as { n: number }).n, 5000)
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM assets WHERE network_location IS NOT NULL').get() as { n: number }).n, 24500)
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM assets WHERE network_device IS NOT NULL').get() as { n: number }).n, 500)
  } finally { w.t.close() }
})

test('a polled device with 2,000 interfaces of non-ASCII names (a 2 MB record) is stored cut to 1 MB and marked, not refused', async () => {
  const w = await world()
  try {
    const big = device('big', '10.0.0.1', { interfaces: Array.from({ length: 2000 }, (_, k) => ({ index: k, name: '日'.repeat(64), alias: '日'.repeat(255), mac: 'a4:bb:cc:00:00:01', up: true })) })
    const small = device('small', '10.0.0.2', {})
    w.t.raw.prepare("INSERT INTO assets (tenant_id, hostname, ip_address) VALUES (?, 'big', '10.0.0.1'), (?, 'small', '10.0.0.2')").run(w.tenantId, w.tenantId)
    const res = await post(w, { devices: [big, small], links: [], hosts: [] })
    assert.equal(res.status, 200)
    const rows = w.t.raw.prepare("SELECT hostname, network_device FROM assets WHERE network_device IS NOT NULL ORDER BY hostname").all() as { hostname: string; network_device: string }[]
    assert.deepEqual(rows.map((r) => r.hostname), ['big', 'small'])
    const b = JSON.parse(rows[0]!.network_device)
    assert.ok(Buffer.byteLength(rows[0]!.network_device) <= 1_000_000)
    assert.equal(b.truncated, true); assert.equal(b.truncated_fields.interfaces.original, 2000); assert.ok(b.interfaces.length > 0 && b.interfaces.length < 2000)
    assert.equal(b.label, 'big')
    assert.equal(JSON.parse(rows[1]!.network_device).truncated, undefined)
  } finally { w.t.close() }
})

test('a device record full of quotes and backslashes is measured escaped: it is cut so its chunk stays under 2 MB', async () => {
  const w = await world()
  try {
    const big = device('big', '10.0.0.1', { interfaces: Array.from({ length: 2000 }, (_, k) => ({ index: k, name: 'g' + k, alias: '"'.repeat(255), mac: 'a4:bb:cc:00:00:01', up: true })) })
    w.t.raw.prepare("INSERT INTO assets (tenant_id, hostname, ip_address) VALUES (?, 'big', '10.0.0.1')").run(w.tenantId)
    assert.ok(Buffer.byteLength(JSON.stringify(JSON.stringify(big))) > 2_000_000)
    const res = await post(w, { devices: [big], links: [], hosts: [] })
    assert.equal(res.status, 200)
    const row = w.t.raw.prepare('SELECT network_device FROM assets WHERE hostname = ?').get('big') as { network_device: string }
    assert.ok(Buffer.byteLength(JSON.stringify(row.network_device)) <= 1_000_000, 'escaped size')
    assert.equal(JSON.parse(row.network_device).truncated, true)
  } finally { w.t.close() }
})

test('GET /links lists the cables of the last 30 days by device and port, with ISO dates', async () => {
  const w = await world()
  try {
    const other = await seedTenant(w.t.db)
    const row = (over: Partial<typeof networkLinks.$inferInsert>) => w.t.db.insert(networkLinks).values({ tenantId: w.tenantId, aName: 'a', aPort: '1', bName: 'b', bPort: '1', protocols: ['cdp'], lastSeen: ago(1), ...over })
    await row({ aName: 'zeta', aPort: 'Gi1', bName: 'b', bPort: '2' })
    await row({ aName: 'alpha', aPort: 'Gi2', bName: 'b', bPort: '3' })
    await row({ aName: 'alpha', aPort: 'Gi1', bName: 'b', bPort: '4' })
    await row({ aName: 'old', aPort: '1', bName: 'b', bPort: '5', lastSeen: ago(31) })
    await w.t.db.insert(networkLinks).values({ tenantId: other, aName: 'x', aPort: '1', bName: 'y', bPort: '1' })
    const res = await callApi(w.env, 'GET', '/api/v1/network/links', { headers: w.h })
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.deepEqual(out.links.map((l: any) => `${l.a.device}/${l.a.port}`), ['alpha/Gi1', 'alpha/Gi2', 'zeta/Gi1'])
    const l = out.links[0]
    assert.match(l.first_seen, ISO); assert.match(l.last_seen, ISO)
    assert.deepEqual(l.protocols, ['cdp']); assert.equal(l.b.asset_id, null); assert.equal(l.agent_id, null)
    assert.match(l.link_id, /^[0-9a-f-]{36}$/)
    const tenantless = await seedUser(w.t.db, { tenantId: null, role: 'tenant_user', username: 'nobody' })
    void tenantless
  } finally { w.t.close() }
})

test('POST /run/:agentId queues one crawl, answers with the waiting one, audits, and refuses what it must', async () => {
  const w = await world()
  try {
    const other = await seedTenant(w.t.db)
    const foreign = (await w.t.db.insert(agents).values({ tenantId: other, name: 'f', kind: 'network', apiKeyHash: 'k' }).returning())[0]!
    const host = await w.mkAgent({ kind: 'host', name: 'pc' })
    const retired = await w.mkAgent({ retiredAt: new Date(), name: 'gone' })
    const run = (id: string) => callApi(w.env, 'POST', `/api/v1/network/run/${id}`, { headers: w.h })
    assert.equal((await run('nope')).status, 400)
    assert.equal((await run('00000000-0000-4000-8000-000000000000')).status, 404)
    assert.equal((await run(foreign.agentId)).status, 404)
    assert.equal((await run(retired.agentId)).status, 400)
    assert.equal((await run(host.agentId)).status, 400)
    const first = await run(w.agent.agentId)
    assert.equal(first.status, 201)
    const made = await json(first)
    assert.equal(made.status, 'pending'); assert.match(made.scan_id, /^[0-9a-f-]{36}$/)
    const job = (await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, made.scan_id)))[0]!
    assert.deepEqual({ type: job.scanType, subnet: job.subnet, status: job.status, info: job.networkInfo, agent: job.agentId, tenant: job.tenantId },
      { type: 'snmp', subnet: 'snmp-crawl', status: 'pending', info: { trigger: 'manual' }, agent: w.agent.agentId, tenant: w.tenantId })
    const audit = (await w.t.db.select().from(auditLogs)).filter((a) => a.actionType === 'agent.network_run')
    assert.equal(audit.length, 1); assert.deepEqual(audit[0]!.newState, { scan_id: made.scan_id }); assert.equal(audit[0]!.targetEntity, w.agent.agentId)
    const second = await run(w.agent.agentId)
    assert.equal(second.status, 200)
    assert.deepEqual(await json(second), { scan_id: made.scan_id, status: 'already waiting' })
    // a running crawl also counts as waiting; the newest of several is the one named
    await w.t.db.update(scanResults).set({ status: 'running' }).where(eq(scanResults.scanId, made.scan_id))
    assert.equal((await json(await run(w.agent.agentId))).scan_id, made.scan_id)
    // the Collector role off refuses
    await w.t.db.update(scanResults).set({ status: 'completed' }).where(eq(scanResults.scanId, made.scan_id))
    await w.t.db.update(agents).set({ policy: { network_poll: false } }).where(eq(agents.agentId, w.agent.agentId))
    assert.equal((await run(w.agent.agentId)).status, 409)
  } finally { w.t.close() }
})

test('GET /map returns the measured map, the networks and the network agents; a bad tenant id answers empty', async () => {
  const w = await world()
  try {
    const router = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'r1', ipAddress: '10.1.0.1', deviceType: 'network',
      networkDevice: { name: 'r1', label: 'r1', seen_at: new Date().toISOString(), interfaces: [], addresses: [] } })
    await w.t.db.update(agents).set({ lastHeartbeat: new Date() }).where(eq(agents.agentId, w.agent.agentId))
    const res = await callApi(w.env, 'GET', '/api/v1/network/map', { headers: w.h })
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.equal(out.days, 30)
    assert.ok(out.nodes.some((n: any) => n.asset_id === router))
    assert.deepEqual(out.agents.map((a: any) => a.name), ['net-agent']); assert.match(out.agents[0].last_heartbeat, ISO)
    assert.ok(Array.isArray(out.networks) && Array.isArray(out.edges))
    const root = await json(await callApi(w.env, 'GET', `/api/v1/network/map?tenant_id=${w.tenantId}`, { headers: w.rootH }))
    assert.ok(root.nodes.some((n: any) => n.asset_id === router))
    assert.deepEqual(await json(await callApi(w.env, 'GET', '/api/v1/network/map?tenant_id=bad', { headers: w.rootH })), { nodes: [], edges: [], agents: [], networks: [], days: 30 })
  } finally { w.t.close() }
})

test('the public address routes list, add, change and remove an address, audited, with the check result', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const list0 = await json(await callApi(w.env, 'GET', '/api/v1/network/public-addresses', { headers: w.h }))
    assert.deepEqual(list0, { items: [], can_edit: true })
    assert.deepEqual(await json(await callApi(w.env, 'GET', '/api/v1/network/public-addresses?tenant_id=bad', { headers: w.rootH })), { items: [], can_edit: false })
    assert.equal((await callApi(w.env, 'POST', '/api/v1/network/public-addresses', { headers: w.h, body: { ip: '10.0.0.1' } })).status, 400)
    const add = await callApi(w.env, 'POST', '/api/v1/network/public-addresses', { headers: w.h, body: { ip: '8.8.8.8', note: 'office' } })
    assert.equal(add.status, 201)
    const made = await json(add)
    assert.equal(made.ip, '8.8.8.8'); assert.equal(made.status, 'ours'); assert.match(made.public_address_id, /^[0-9a-f-]{36}$/)
    assert.ok(made.check === null || typeof made.check.addresses === 'number')
    // again: the same row, status back to ours, the note kept when none is sent
    await w.t.db.update(publicAddresses).set({ status: 'not_ours' }).where(eq(publicAddresses.publicAddressId, made.public_address_id))
    const again = await json(await callApi(w.env, 'POST', '/api/v1/network/public-addresses', { headers: w.h, body: { ip: '8.8.8.8' } }))
    assert.equal(again.public_address_id, made.public_address_id)
    const row = (await w.t.db.select().from(publicAddresses))[0]!
    assert.equal(row.status, 'ours'); assert.equal(row.note, 'office'); assert.ok(row.updatedAt instanceof Date)
    assert.equal((await w.t.db.select().from(publicAddresses)).length, 1)
    // change
    assert.equal((await callApi(w.env, 'PATCH', '/api/v1/network/public-addresses/bad', { headers: w.h, body: { note: 'x' } })).status, 400)
    assert.equal((await callApi(w.env, 'PATCH', `/api/v1/network/public-addresses/${made.public_address_id}`, { headers: w.h, body: {} })).status, 400)
    assert.equal((await callApi(w.env, 'PATCH', '/api/v1/network/public-addresses/00000000-0000-4000-8000-000000000000', { headers: w.h, body: { note: 'x' } })).status, 404)
    const patched = await json(await callApi(w.env, 'PATCH', `/api/v1/network/public-addresses/${made.public_address_id}`, { headers: w.h, body: { status: 'not_ours', note: '' } }))
    assert.deepEqual({ ...patched, check: undefined }, { public_address_id: made.public_address_id, ip: '8.8.8.8', status: 'not_ours', note: null, check: undefined })
    const noteOnly = await json(await callApi(w.env, 'PATCH', `/api/v1/network/public-addresses/${made.public_address_id}`, { headers: w.h, body: { note: 'later' } }))
    assert.equal(noteOnly.status, 'not_ours'); assert.equal(noteOnly.note, 'later'); assert.equal(noteOnly.check, null)
    const listed = await json(await callApi(w.env, 'GET', '/api/v1/network/public-addresses', { headers: w.h }))
    assert.deepEqual(listed.items.map((i: any) => [i.ip, i.status]), [['8.8.8.8', 'not_ours']])
    // remove
    assert.equal((await callApi(w.env, 'DELETE', '/api/v1/network/public-addresses/bad', { headers: w.h })).status, 400)
    assert.equal((await callApi(w.env, 'DELETE', '/api/v1/network/public-addresses/00000000-0000-4000-8000-000000000000', { headers: w.h })).status, 404)
    const del = await json(await callApi(w.env, 'DELETE', `/api/v1/network/public-addresses/${made.public_address_id}`, { headers: w.h }))
    assert.equal(del.ok, true)
    assert.equal((await w.t.db.select().from(publicAddresses)).length, 0)
    const audits = (await w.t.db.select().from(auditLogs)).map((a) => a.actionType).sort()
    assert.deepEqual(audits, ['public_address.add', 'public_address.add', 'public_address.delete', 'public_address.update', 'public_address.update'])
  } finally { errors.restore(); w.t.close() }
})
void ({} as T)
