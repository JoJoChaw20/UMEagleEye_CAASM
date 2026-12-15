// POST /scans/ingest (routes/scans.ts) on D1. Expected values come from the Postgres code of e2e48f7 (one db.batch per chunk of 100
// planned statements, `|| ::jsonb` network_info, now() - make_interval for the passive fold, IS NOT DISTINCT FROM, inArray lists).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { agents, assetAddresses, assetSources, assets, events, scanResults } from '../db/schema.d1'

before(() => { mock.method(console, 'log', () => {}); mock.method(console, 'warn', () => {}) })
after(() => { mock.restoreAll() })

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as Record<string, any>
const KEY = 'agent-key-for-the-test'
const sha = async (s: string) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))).map((b) => b.toString(16).padStart(2, '0')).join('')
const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000)
type T = ReturnType<typeof testDb>

async function world(over: { net?: boolean } = {}) {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  // no background relationship refresh behind the upload (its own budget is in relationshipBudget.d1.test.ts)
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner' })
  const h = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'owner' })
  const agent = (await t.db.insert(agents).values({ tenantId, name: 'pc-01', apiKeyHash: await sha(KEY), kind: over.net ? 'network' : 'host', lastHeartbeat: new Date(),
    reported: { networks: ['10.0.0.0/20'], settings: {}, capabilities: {}, policy_version: 'v' }, gatewayIp: '10.0.0.5' }).returning())[0]!
  const scan = async (o: Partial<typeof scanResults.$inferInsert> = {}) =>
    (await t.db.insert(scanResults).values({ agentId: agent.agentId, tenantId, scanType: 'active', subnet: '10.0.0.0/20', status: 'running', hostsDiscovered: 0, rawResults: [], ...o }).returning())[0]!
  return { t, env, tenantId, h, agent, scan }
}
type W = Awaited<ReturnType<typeof world>>
const ingest = (w: W, body: unknown, headers: Record<string, string> = { Authorization: `Bearer ${KEY}` }) =>
  callApi(w.env, 'POST', '/api/v1/scans/ingest', { headers, body })
const host = (i: number, over: Record<string, unknown> = {}) => ({
  ip: `10.0.${i >> 8}.${i & 255}`, hostname: `h${i}`, mac: `a4:bb:cc:00:${((i >> 8) & 255).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}`,
  ports: [{ port: 22, protocol: 'tcp', service: 'ssh', product: 'OpenSSH', version: '8.9' }], os: { name: 'linux' }, ...over,
})
const count = (w: W, table: string, where = '1=1') => (w.t.raw.prepare(`SELECT count(*) AS n FROM ${table} WHERE ${where}`).get() as { n: number }).n

test('the ingest refuses a missing header, an unknown agent, a wrong key, a missing scan and another agent\'s scan', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const body = (extra: Record<string, unknown> = {}) => ({ agent_id: w.agent.agentId, scan_id: undefined, hosts: [host(1)], ...extra })
    assert.equal((await ingest(w, body(), {})).status, 401)
    assert.equal((await ingest(w, { ...body(), agent_id: '00000000-0000-4000-8000-000000000000' })).status, 401)
    assert.equal((await ingest(w, body(), { Authorization: 'Bearer wrong' })).status, 401)
    assert.equal((await ingest(w, body())).status, 400, 'an active upload needs its scan_id')
    assert.equal((await ingest(w, body({ scan_id: '00000000-0000-4000-8000-000000000000' }))).status, 404)
    const other = (await w.t.db.insert(agents).values({ tenantId: w.tenantId, name: 'other', apiKeyHash: 'x' }).returning())[0]!
    const foreign = await w.scan({ agentId: other.agentId })
    assert.equal((await ingest(w, body({ scan_id: foreign.scanId }))).status, 404)
    assert.equal((await ingest(w, { ...body(), hosts: 'x' })).status, 400)
    assert.equal((await ingest(w, { ...body(), hosts: Array.from({ length: 4097 }, (_, i) => ({ ip: `10.1.${i >> 8}.${i & 255}` })) })).status, 400)
  } finally { errors.restore(); w.t.close() }
})

test('an active upload creates the devices with their address, alert, source and ports, completes the record and queues the follow-ups', async () => {
  const w = await world()
  try {
    const s = await w.scan()
    const res = await ingest(w, { agent_id: w.agent.agentId, scan_id: s.scanId, hosts: [host(1), host(2, { hostname: null, mac: null }), host(3, { ports: [] })],
      network: { subnet: '10.0.0.0/20', lan_subnet: '10.0.0.0/20', gateway_ip: '10.0.0.1', gateway_mac: 'aa:bb:cc:dd:ee:ff', scanned_ports: [22, 80] } })
    assert.equal(res.status, 200)
    assert.deepEqual(await json(res), { message: 'Scan results ingested', scan_id: s.scanId, scan_type: 'active', hosts_discovered: 3, assets_upserted: 3, failed_hosts: 0 })
    const list = await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))
    assert.equal(list.length, 3)
    const a1 = list.find((a) => a.hostname === 'h1')!
    assert.equal(a1.ipAddress, '10.0.0.1'); assert.equal(a1.macAddress, 'a4:bb:cc:00:00:01'); assert.equal(a1.source, 'scan_active'); assert.equal(a1.inMyAssets, false)
    assert.equal(typeof a1.isInternetFacing, 'boolean'); assert.ok(a1.lastScanned instanceof Date); assert.ok(a1.portsSeenAt instanceof Date)
    assert.deepEqual((a1.osInfo as any).ports, ['22/tcp']); assert.deepEqual((a1.baselineState as any).ports, [22])
    assert.equal((a1.osInfo as any).services[0].service, 'ssh')
    assert.ok(typeof a1.criticalityScore === 'number' && a1.criticalityScore > 0)
    const addrs = await w.t.db.select().from(assetAddresses)
    assert.equal(addrs.length, 3); assert.ok(addrs.every((a) => a.endedAt === null && a.networkKey === '10.0.0.0/20' && a.tenantId === w.tenantId))
    const alerts = await w.t.db.select().from(events).where(eq(events.eventType, 'new_device'))
    assert.equal(alerts.length, 3); assert.ok(alerts.every((e) => e.eventType === 'new_device' && e.status === 'open'))
    assert.deepEqual((alerts.find((e) => e.assetId === a1.assetId)!.details as any), { ip: '10.0.0.1', mac: 'a4:bb:cc:00:00:01', hostname: 'h1', source: (alerts[0]!.details as any).source })
    const src = await w.t.db.select().from(assetSources)
    assert.equal(src.length, 3); assert.ok(src.every((r) => r.sourceKind === 'active_scan' && r.sourceRef === w.agent.agentId))
    const rec = (await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, s.scanId)))[0]!
    assert.equal(rec.status, 'completed'); assert.equal(rec.hostsDiscovered, 3); assert.ok(rec.completedAt instanceof Date)
    assert.equal((rec.rawResults as any[]).length, 3)
    assert.deepEqual(rec.networkInfo, { subnet: '10.0.0.0/20', lan_subnet: '10.0.0.0/20', gateway_ip: '10.0.0.1', gateway_mac: 'aa:bb:cc:dd:ee:ff', scanned_ports: [22, 80] })
    assert.ok((rec.rawResults as any[]).every((h) => typeof h.suggestion === 'string'))
    const sent = (w.env.ADVISORY_QUEUE.sent as any[]).map((m) => m.type).sort()
    assert.deepEqual(sent.filter((t) => t !== 'kg_sync'), ['drift_check', 'service_cves'])
    assert.equal(((w.env.ADVISORY_QUEUE.sent as any[]).find((m) => m.type === 'drift_check')).assetIds.length, 3)
    assert.equal((await w.t.db.select().from(agents).where(eq(agents.agentId, w.agent.agentId)))[0]!.status, 'online')
  } finally { w.t.close() }
})

test('a second upload updates the devices, moves a DHCP address, keeps one current address per IP and raises no second alert', async () => {
  const w = await world()
  try {
    const s1 = await w.scan()
    await ingest(w, { agent_id: w.agent.agentId, scan_id: s1.scanId, hosts: [host(1), host(2)] })
    const before = await w.t.db.select().from(assets)
    const s2 = await w.scan()
    const res = await ingest(w, { agent_id: w.agent.agentId, scan_id: s2.scanId, network: { lan_subnet: '10.0.0.0/20' },
      hosts: [host(1, { hostname: 'renamed', ports: [{ port: 22, protocol: 'tcp', service: 'ssh' }, { port: 443, protocol: 'tcp', service: 'https' }] }),
        host(2, { ip: '10.0.5.99' })] })       // the same MAC on a new address
    assert.deepEqual({ ...(await json(res)) }, { message: 'Scan results ingested', scan_id: s2.scanId, scan_type: 'active', hosts_discovered: 2, assets_upserted: 2, failed_hosts: 0 })
    const after = await w.t.db.select().from(assets)
    assert.equal(after.length, 2, 'matched, not created again')
    const a1 = after.find((a) => a.assetId === before.find((b) => b.hostname === 'h1')!.assetId)!
    assert.equal(a1.hostname, 'h1', 'a stored name is kept (fill-only)')
    assert.deepEqual((a1.osInfo as any).ports, ['22/tcp', '443/tcp'])
    assert.ok(a1.updatedAt.getTime() >= before.find((b) => b.assetId === a1.assetId)!.updatedAt.getTime())
    const a2 = after.find((a) => a.assetId === before.find((b) => b.hostname === 'h2')!.assetId)!
    assert.equal(a2.ipAddress, '10.0.5.99')
    const current = await w.t.db.select().from(assetAddresses).where(eq(assetAddresses.assetId, a2.assetId))
    assert.deepEqual(current.filter((a) => !a.endedAt).map((a) => a.ipAddress), ['10.0.5.99'])
    assert.deepEqual(current.filter((a) => a.endedAt).map((a) => a.ipAddress), ['10.0.0.2'])
    assert.ok(current.find((a) => a.endedAt)!.endedAt instanceof Date)
    assert.equal(count(w, 'events', "event_type = 'new_device'"), 2, "'events' event_type = 'new_device'")
    assert.equal(count(w, 'asset_addresses', 'ended_at IS NULL'), 2, "'asset_addresses' 'ended_at IS NULL'")
  } finally { w.t.close() }
})

test('two hosts of one upload that are one device (same MAC) are written in order: the last values stand', async () => {
  const w = await world()
  try {
    const known = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'one', ipAddress: '10.0.0.1', macAddress: 'a4:bb:cc:00:00:09', deviceType: 'workstation' })
    await w.t.db.insert(assetAddresses).values({ assetId: known, tenantId: w.tenantId, networkKey: '10.0.0.0/20', ipAddress: '10.0.0.1', macAddress: 'a4:bb:cc:00:00:09' })
    const s = await w.scan()
    const res = await ingest(w, { agent_id: w.agent.agentId, scan_id: s.scanId, network: { lan_subnet: '10.0.0.0/20' },
      hosts: [{ ip: '10.0.0.1', mac: 'a4:bb:cc:00:00:09', hostname: 'one', ports: [{ port: 22 }] }, { ip: '10.0.0.2', mac: 'a4:bb:cc:00:00:09', hostname: 'one', ports: [{ port: 80 }] }] })
    assert.equal(res.status, 200)
    assert.equal(count(w, 'assets'), 1, "'assets' ")
    const a = (await w.t.db.select().from(assets))[0]!
    assert.equal(a.ipAddress, '10.0.0.2', 'the later sighting of the pair')
    assert.equal(count(w, 'asset_addresses', 'ended_at IS NULL'), 1, "'asset_addresses' 'ended_at IS NULL'")
  } finally { w.t.close() }
})

test('passive uploads make one record per agent, network and hour: the next one folds its hosts in; another LAN starts a new record', async () => {
  const w = await world()
  try {
    const post = (hosts: unknown[], network: unknown) => ingest(w, { agent_id: w.agent.agentId, scan_type: 'passive', hosts, network })
    const a = await json(await post([host(1)], { lan_subnet: '10.0.0.0/20', subnet: '10.0.0.0/20' }))
    assert.equal(a.scan_type, 'passive'); assert.equal(count(w, 'scan_results', "scan_type = 'passive'"), 1)
    const b = await json(await post([host(1), host(2)], { lan_subnet: '10.0.0.0/20', subnet: '10.0.0.0/20' }))
    assert.equal(b.scan_id, a.scan_id, 'folded into the hour\'s record')
    const rec = (await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, a.scan_id)))[0]!
    assert.equal(rec.status, 'completed'); assert.equal(rec.subnet, 'arp-discovery'); assert.equal(rec.hostsDiscovered, 2)
    assert.deepEqual((rec.rawResults as any[]).map((h) => h.ip).sort(), ['10.0.0.1', '10.0.0.2'])
    assert.equal((rec.networkInfo as any).lan_subnet, '10.0.0.0/20')
    const c = await json(await post([host(3)], { lan_subnet: '10.9.0.0/24', subnet: '10.9.0.0/24' }))
    assert.notEqual(c.scan_id, a.scan_id)
    // an upload with no network folds into the record that has none, not into a record of a network
    const d = await json(await post([host(4)], undefined))
    assert.notEqual(d.scan_id, a.scan_id); assert.notEqual(d.scan_id, c.scan_id)
    assert.equal((await json(await post([host(5)], undefined))).scan_id, d.scan_id)
    // an hour old: a new record
    w.t.raw.prepare('UPDATE scan_results SET started_at = ? WHERE scan_id = ?').run(ago(61).toISOString(), a.scan_id)
    const e = await json(await post([host(6)], { lan_subnet: '10.0.0.0/20', subnet: '10.0.0.0/20' }))
    assert.notEqual(e.scan_id, a.scan_id)
    assert.equal(count(w, 'scan_results', "scan_type = 'passive'"), 4)
    // passive uploads leave the ports alone and set no ports_seen_at
    assert.equal(count(w, 'assets', 'ports_seen_at IS NOT NULL'), 0, "'assets' 'ports_seen_at IS NOT NULL'")
    assert.equal((await w.t.db.select().from(assets)).every((x) => x.source === 'scan_passive'), true)
  } finally { w.t.close() }
})

test('a network agent\'s crawl (scan_type snmp) stores its devices as network devices and folds into its crawl record', async () => {
  const w = await world({ net: true })
  try {
    const res = await ingest(w, { agent_id: w.agent.agentId, scan_type: 'snmp', hosts: [{ ip: '10.0.0.1', mac: 'a4:bb:cc:00:00:01', hostname: 'rtr', snmp_sysname: 'rtr-core', snmp_sysdescr: 'Cisco IOS Software', snmp_interfaces: ['Gi1', 'Gi2'] }] })
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.equal(out.scan_type, 'snmp')
    const rec = (await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, out.scan_id)))[0]!
    assert.equal(rec.subnet, 'snmp-crawl'); assert.equal(rec.scanType, 'snmp')
    const a = (await w.t.db.select().from(assets))[0]!
    assert.equal(a.deviceType, 'network'); assert.equal(a.source, 'scan_network'); assert.equal(a.hostKey, 'rtr-core')
    assert.equal(a.portsSeenAt, null)
    assert.deepEqual((a.osInfo as any).snmp_interfaces, ['Gi1', 'Gi2'])
    assert.ok((w.env.ADVISORY_QUEUE.sent as any[]).some((m) => m.type === 'service_cves'))
  } finally { w.t.close() }
})

test('a scan of a new device puts its findings on the device\'s alert', async () => {
  const w = await world()
  try {
    const asset = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'h9', ipAddress: '10.0.0.9', macAddress: 'a4:bb:cc:00:00:09' })
    await w.t.db.insert(assetAddresses).values({ assetId: asset, tenantId: w.tenantId, networkKey: '10.0.0.0/20', ipAddress: '10.0.0.9', macAddress: 'a4:bb:cc:00:00:09' })
    const ev = await seedEvent(w.t.db, { assetId: asset, eventType: 'new_device', severity: 'low', details: { ip: '10.0.0.9' } })
    const s = await w.scan({ subnet: '10.0.0.9', networkInfo: { trigger: 'new_device', event_id: ev, asset_id: asset, not_before: ago(5).toISOString() } })
    const res = await ingest(w, { agent_id: w.agent.agentId, scan_id: s.scanId, network: { lan_subnet: '10.0.0.0/20' }, hosts: [host(9)] })
    assert.equal(res.status, 200)
    const details = JSON.parse((w.t.raw.prepare('SELECT details FROM events WHERE event_id = ?').get(ev) as { details: string }).details)
    assert.equal(details.investigation.status, 'completed'); assert.equal(details.investigation.scan_id, s.scanId)
    const rec = (await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, s.scanId)))[0]!
    assert.equal((rec.networkInfo as any).trigger, 'new_device', 'the network block is merged: the investigation link stays')
    assert.equal((rec.networkInfo as any).lan_subnet, '10.0.0.0/20')
  } finally { w.t.close() }
})

test('a network scan leaves out the polled routers\' own interface addresses', async () => {
  const w = await world()
  try {
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'core', ipAddress: '10.0.0.250', deviceType: 'network', networkDevice: { addresses: [{ ip: '10.0.0.250' }, { ip: '10.0.1.1' }, { ip: '10.0.2.1' }] } })
    const s = await w.scan()
    const out = await json(await ingest(w, { agent_id: w.agent.agentId, scan_id: s.scanId, hosts: [host(1), { ip: '10.0.1.1' }, { ip: '10.0.2.1' }] }))
    assert.equal(out.hosts_discovered, 1)
    assert.equal(count(w, 'assets', "ip_address = '10.0.1.1'"), 0, "'assets' ip_address = '10.0.1.1'")
  } finally { w.t.close() }
})

test('a chunk that hits a unique violation is retried host by host (the race of two uploads)', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const s = await w.scan()
    const real = w.t.d1.batch.bind(w.t.d1)
    let thrown = 0
    ;(w.t.d1 as any).batch = async (stmts: unknown[]) => {
      if (thrown === 0 && (stmts as any[]).some((x) => /INSERT INTO "?asset_addresses"?/i.test(String(x?.sql ?? x?.query ?? '')) || true) && thrown++ === 0) {
        throw new Error('D1_ERROR: UNIQUE constraint failed: asset_addresses.tenant_id, asset_addresses.network_key, asset_addresses.ip_address: SQLITE_CONSTRAINT')
      }
      return real(stmts as never)
    }
    const res = await ingest(w, { agent_id: w.agent.agentId, scan_id: s.scanId, network: { lan_subnet: '10.0.0.0/20' }, hosts: [host(1), host(2)] })
    ;(w.t.d1 as any).batch = real
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.equal(out.failed_hosts, 0); assert.equal(out.assets_upserted, 2)
    assert.equal(count(w, 'assets'), 2, "'assets' "); assert.equal(count(w, 'asset_addresses', 'ended_at IS NULL'), 2, "'asset_addresses' 'ended_at IS NULL'")
    assert.equal(count(w, 'events', "event_type = 'new_device'"), 2, "'events' event_type = 'new_device'")
    assert.ok(thrown >= 1)
  } finally { errors.restore(); w.t.close() }
})

// ── the largest upload ───────────────────────────────────────────────────────────────────────────
test('an upload of 4,096 new hosts, then 4,096 changed ones, stays under 1000 statements for the whole request, on a tenant of 300 other devices', async () => {
  const w = await world()
  try {
    w.t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, ip_address, mac_address)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 300) SELECT ?, 'other' || i, '172.16.' || (i / 250) || '.' || (i % 250), printf('b4:00:00:00:%02x:%02x', i / 256, i % 256) FROM n`).run(w.tenantId)
    const s1 = await w.scan()
    const hosts = Array.from({ length: 4096 }, (_, i) => host(i))
    let from = w.t.stats.statements
    const res = await ingest(w, { agent_id: w.agent.agentId, scan_id: s1.scanId, network: { lan_subnet: '10.0.0.0/16', gateway_ip: '10.0.0.1', scanned_ports: [22] }, hosts })
    const first = w.t.stats.statements - from
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.equal(out.assets_upserted, 4096); assert.equal(out.failed_hosts, 0)
    process.stdout.write(`# INGEST 4096 new hosts: ${first} statements\n`)
    assert.ok(first < 1000, `${first} statements for 4,096 new hosts`)
    assert.equal(count(w, 'assets', "hostname LIKE 'h%'"), 4096, "'assets' hostname LIKE 'h%'")
    assert.equal(count(w, 'asset_addresses', 'ended_at IS NULL AND network_key IS NOT NULL'), 4096, "'asset_addresses' 'ended_at IS NULL AND network_key IS NOT NULL'")
    assert.equal(count(w, 'events', "event_type = 'new_device'"), 4096, "'events' event_type = 'new_device'")
    assert.equal(count(w, 'assets', 'ports_seen_at IS NOT NULL'), 4096, "'assets' 'ports_seen_at IS NOT NULL'")
    assert.equal(count(w, 'asset_sources', "source_kind = 'active_scan'"), 4096, "'asset_sources' source_kind = 'active_scan'")
    assert.equal(count(w, 'scan_results', "status = 'completed' AND hosts_discovered = 4096"), 1, "'scan_results' status = 'completed' AND hosts_discovered = 4096")
    assert.equal((w.env.ADVISORY_QUEUE.sent as any[]).filter((m) => m.type === 'drift_check').reduce((n, m) => n + m.assetIds.length, 0), 4096)
    // the second upload: every host changed (new ports, another hostname kept), half of them move to another address
    const s2 = await w.scan()
    const changed = hosts.map((h, i) => ({ ...h, ip: i % 2 ? `10.0.${100 + (i >> 8)}.${i & 255}` : h.ip, ports: [{ port: 22, protocol: 'tcp', service: 'ssh' }, { port: 8000 + (i % 100), protocol: 'tcp', service: 'http' }] }))
    from = w.t.stats.statements
    const res2 = await ingest(w, { agent_id: w.agent.agentId, scan_id: s2.scanId, network: { lan_subnet: '10.0.0.0/16', gateway_ip: '10.0.0.1', scanned_ports: [22, 8000] }, hosts: changed })
    const second = w.t.stats.statements - from
    assert.equal(res2.status, 200)
    assert.equal((await json(res2)).assets_upserted, 4096)
    process.stdout.write(`# INGEST 4096 changed hosts: ${second} statements\n`)
    assert.ok(second < 1000, `${second} statements for 4,096 changed hosts`)
    assert.equal(count(w, 'assets', "hostname LIKE 'h%'"), 4096, 'matched, none created')
    assert.equal(count(w, 'asset_addresses', 'ended_at IS NULL'), 4096, "'asset_addresses' 'ended_at IS NULL'")
    assert.equal(count(w, 'asset_addresses', 'ended_at IS NOT NULL'), 2048, "'asset_addresses' 'ended_at IS NOT NULL'")
    assert.equal(count(w, 'events', "event_type = 'new_device'"), 4096, "'events' event_type = 'new_device'")
  } finally { w.t.close() }
})

test('an upload of 4,096 hosts with heavy facts (1,024 ports and 1,024 interfaces each on 20 of them) is cut into statements by size', async () => {
  const w = await world()
  try {
    const s = await w.scan()
    const heavy = (i: number) => host(i, {
      ports: Array.from({ length: 1024 }, (_, p) => ({ port: p + 1, protocol: 'tcp', service: 'svc', product: 'p'.repeat(20), version: '1.0', banner: 'b'.repeat(150) })),
      snmp_interfaces: Array.from({ length: 1024 }, (_, p) => `Gi0/${p}`),
    })
    const hosts = Array.from({ length: 4096 }, (_, i) => (i < 20 ? heavy(i) : host(i)))
    const from = w.t.stats.statements
    const res = await ingest(w, { agent_id: w.agent.agentId, scan_id: s.scanId, network: { lan_subnet: '10.0.0.0/20' }, hosts })
    const used = w.t.stats.statements - from
    assert.equal(res.status, 200)
    assert.equal((await json(res)).assets_upserted, 4096)
    process.stdout.write(`# INGEST 4096 hosts, 20 heavy: ${used} statements\n`)
    assert.ok(used < 1000, `${used} statements`)
    assert.equal(count(w, 'assets', "hostname LIKE 'h%'"), 4096, "'assets' hostname LIKE 'h%'")
    // the Discovery record (one D1 value, 2 MB at most) lost detail, not hosts, and says so
    const rec = w.t.raw.prepare('SELECT raw_results, hosts_discovered, network_info FROM scan_results WHERE scan_id = ?').get(s.scanId) as { raw_results: string; hosts_discovered: number; network_info: string }
    assert.ok(Buffer.byteLength(rec.raw_results) <= 1_500_000, `${Buffer.byteLength(rec.raw_results)} bytes stored`)
    const stored = JSON.parse(rec.raw_results) as Record<string, any>[]
    assert.equal(stored.length, 4096); assert.equal(rec.hosts_discovered, 4096)
    assert.equal(stored[0]!.ip, hosts[0]!.ip); assert.equal(stored[0]!.truncated, true); assert.equal(stored[0]!.truncated_fields.ports.original, 1024)
    assert.equal(stored[4000]!.truncated, undefined); assert.equal(stored[4000]!.ports.length, 1)
    const info = JSON.parse(rec.network_info)
    assert.equal(info.raw_results_truncated.original_hosts, 4096); assert.equal(info.raw_results_truncated.kept_hosts, 4096); assert.ok(info.raw_results_truncated.hosts_trimmed >= 1)
    assert.equal(info.lan_subnet, '10.0.0.0/20')                       // the agent's own network block is still there
  } finally { w.t.close() }
})

test('a host entry over 1 MB is cut by its other fields: its ports are never cut', async () => {
  const w = await world()
  try {
    const s = await w.scan()
    const h = host(1, { ports: Array.from({ length: 1000 }, (_, p) => ({ port: p + 1, protocol: 'tcp', service: 'svc', banner: 'b'.repeat(1100) })), os: { name: 'linux', notes: Array.from({ length: 1000 }, (_, i) => 'n'.repeat(300) + i) } })
    assert.ok(Buffer.byteLength(JSON.stringify(h)) > 1_000_000)
    const res = await ingest(w, { agent_id: w.agent.agentId, scan_id: s.scanId, network: { lan_subnet: '10.0.0.0/20' }, hosts: [h] })
    assert.equal(res.status, 200)
    const rec = w.t.raw.prepare('SELECT raw_results FROM scan_results WHERE scan_id = ?').get(s.scanId) as { raw_results: string }
    const stored = JSON.parse(rec.raw_results)[0]
    assert.equal(stored.ports.length, 1000)
    assert.equal(stored.truncated_fields?.ports, undefined)
    assert.equal(stored.truncated, true)
  } finally { w.t.close() }
})

test('a normal upload keeps its Discovery record as sent: no trimming marker anywhere', async () => {
  const w = await world()
  try {
    const s = await w.scan()
    const hosts = Array.from({ length: 300 }, (_, i) => host(i))
    const res = await ingest(w, { agent_id: w.agent.agentId, scan_id: s.scanId, network: { lan_subnet: '10.0.0.0/20' }, hosts })
    assert.equal(res.status, 200)
    const rec = w.t.raw.prepare('SELECT raw_results, network_info FROM scan_results WHERE scan_id = ?').get(s.scanId) as { raw_results: string; network_info: string }
    const stored = JSON.parse(rec.raw_results) as Record<string, any>[]
    assert.equal(stored.length, 300)
    for (let i = 0; i < 300; i++) { assert.deepEqual(stored[i]!.ports, hosts[i]!.ports); assert.equal(stored[i]!.truncated, undefined) }
    assert.equal(JSON.parse(rec.network_info).raw_results_truncated, undefined)
    // the stored text is what the server sent on, byte for byte: the hosts, each with the description and suggestion it adds
    assert.equal(rec.raw_results, JSON.stringify(stored))
    assert.equal(rec.raw_results, JSON.stringify(hosts.map((h, i) => ({ ...h, description: stored[i]!.description, suggestion: stored[i]!.suggestion }))))
  } finally { w.t.close() }
})
void ({} as T)
