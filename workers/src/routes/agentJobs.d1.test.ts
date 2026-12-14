// What an agent's heartbeat and a creating inventory upload set going (routes/agents.ts with services/pendingJobs.ts, discoverySensor.ts,
// relationshipRefresh.ts), counted for the whole request including what it leaves to waitUntil, on D1 (Task 8's areas).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { agents, discoverySensors, scanResults } from '../db/schema.d1'

before(() => { mock.method(console, 'log', () => {}); mock.method(console, 'warn', () => {}) })
after(() => { mock.restoreAll() })

const json = async (r: Response) => (await r.json()) as Record<string, any>
const sha = async (s: string) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))).map((b) => b.toString(16).padStart(2, '0')).join('')
const keyOf = (name: string) => `key-of-${name}`

async function world(tenantOver: Parameters<typeof seedTenant>[1] = {}) {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db, tenantOver)
  const mk = async (name: string, over: Partial<typeof agents.$inferInsert> = {}) =>
    (await t.db.insert(agents).values({ tenantId, name, apiKeyHash: await sha(keyOf(name)), ...over }).returning())[0]!
  const beat = async (name: string, agentId: string, body: Record<string, unknown>, background?: Promise<unknown>[]) =>
    callApi(env, 'POST', `/api/v1/agents/${agentId}/heartbeat`, { headers: { Authorization: `Bearer ${keyOf(name)}` }, body, background })
  return { t, env, tenantId, mk, beat }
}

test('a heartbeat asking for jobs gets the agent\'s own jobs (the claim gives each job to one caller) in a few statements', async () => {
  const w = await world()
  try {
    const a = await w.mk('a'); const b = await w.mk('b')
    const job = (agentId: string, i: number, over: Partial<typeof scanResults.$inferInsert> = {}) =>
      w.t.db.insert(scanResults).values({ agentId, tenantId: w.tenantId, scanType: 'passive', subnet: `arp-${i}`, status: 'pending', hostsDiscovered: 0, rawResults: [], ...over }).returning()
    for (let i = 0; i < 8; i++) await job(a.agentId, i)
    for (let i = 0; i < 3; i++) await job(b.agentId, i)
    const from = w.t.stats.statements
    const [ra, rb] = await Promise.all([w.beat('a', a.agentId, { want_jobs: true }), w.beat('b', b.agentId, { want_jobs: true })])
    const used = w.t.stats.statements - from
    assert.equal(ra.status, 200); assert.equal(rb.status, 200)
    const sa = (await json(ra)).scans as { scanId: string }[]
    const sb = (await json(rb)).scans as { scanId: string }[]
    assert.equal(sa.length, 5, 'at most five jobs at a time')
    assert.equal(sb.length, 3)
    const idsOfA = new Set((await w.t.db.select().from(scanResults).where(eq(scanResults.agentId, a.agentId))).map((r) => r.scanId))
    assert.ok(sa.every((s) => idsOfA.has(s.scanId)), 'only its own jobs')
    assert.ok(sb.every((s) => !idsOfA.has(s.scanId)))
    process.stdout.write(`# HEARTBEAT want_jobs, two agents: ${used} statements\n`)
    assert.ok(used < 40, `${used} statements for two heartbeats`)
    // an old pending job is failed on the way, once
    await job(a.agentId, 99, { startedAt: new Date(Date.now() - 20 * 60_000) })
    const again = await json(await w.beat('a', a.agentId, { want_jobs: true }))
    assert.equal(again.scans.length, 5)
    assert.equal((w.t.raw.prepare("SELECT count(*) AS n FROM scan_results WHERE status = 'failed'").get() as { n: number }).n, 1)
  } finally { w.t.close() }
})

test('a heartbeat that reports new networks has the discovery sensors chosen in the background, in a few statements', async () => {
  const w = await world({ discoverySensor: true })
  try {
    const host = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'srv', ipAddress: '10.0.0.7', endpointInventory: { hardware: { form_factor: 'server' }, os: { role: 'server' } } })
    const a = await w.mk('a', { hostAssetId: host, gatewayIp: '10.0.0.7', lastHeartbeat: new Date(), reported: { networks: [], settings: {}, capabilities: {}, policy_version: 'v' } })
    const nets = Array.from({ length: 12 }, (_, i) => `10.${i}.0.0/24`)
    const background: Promise<unknown>[] = []
    const from = w.t.stats.statements
    const res = await w.beat('a', a.agentId, { networks: nets, policy_version: 'v', want_jobs: true }, background)
    assert.equal(res.status, 200)
    await Promise.all(background)
    const used = w.t.stats.statements - from
    process.stdout.write(`# HEARTBEAT 12 new networks + sensor refresh: ${used} statements\n`)
    assert.ok(used < 60, `${used} statements`)
    assert.ok(background.length >= 1, 'the sensor refresh ran behind the response')
    const sensors = await w.t.db.select().from(discoverySensors)
    assert.equal(sensors.length, 12)
    assert.ok(sensors.every((s) => s.agentId === a.agentId))
  } finally { w.t.close() }
})

// The relationship refresh a creating upload starts runs here with NO lock held off: rebuilding the topology and inferring the
// relationships of a tenant of several hundred devices, up to 3 rounds (services/relationshipRefresh.ts), all behind the response.
test('a creating agent upload at the real maxima, with its relationship refresh behind it, stays under 1000 statements on a tenant of 600 devices', async () => {
  const w = await world()
  try {
    // 600 other devices: a router, 20 switches, servers and workstations on a /16, a few addresses each
    w.t.raw.prepare(`INSERT INTO assets (tenant_id, hostname, ip_address, mac_address, device_type, source)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 600)
      SELECT ?, 'dev' || i, '10.20.' || (i / 250) || '.' || (i % 250 + 1), printf('b4:00:00:00:%02x:%02x', i / 256, i % 256),
        CASE WHEN i = 0 THEN 'network' WHEN i < 21 THEN 'network' WHEN i < 120 THEN 'server' ELSE 'workstation' END, 'scan_active' FROM n`).run(w.tenantId)
    w.t.raw.prepare(`INSERT INTO asset_addresses (asset_id, tenant_id, network_key, ip_address, mac_address)
      SELECT asset_id, tenant_id, '10.20.0.0/16', ip_address, mac_address FROM assets WHERE tenant_id = ?`).run(w.tenantId)
    const a = await w.mk('pc-01')
    const nics = Array.from({ length: 64 }, (_, i) => ({ name: `n${i}`, mac: `a4:bb:cc:00:${(i >> 4).toString(16)}${(i & 15).toString(16)}:01`, physical: true,
      ipv4: Array.from({ length: 32 }, (_, j) => `10.${100 + i}.${j}.1`) }))
    const listening = Array.from({ length: 5000 }, (_, i) => ({ port: i + 1, proto: 'tcp', process: `p${i}` }))
    const software = Array.from({ length: 5000 }, (_, i) => ({ name: `new-${i}`, version: '1.0', publisher: 'Pub' }))
    const body = {
      schema: 1, platform: 'linux', collected_at: new Date().toISOString(),
      identity: { hostname: 'pc-01', machine_id: '0123456789abcdef0123456789abcdef' },
      hardware: { manufacturer: 'Dell', form_factor: 'desktop', model: 'OptiPlex 7090' }, os: { role: 'workstation' },
      network: { primary_ip: '10.20.0.77', interfaces: nics, listening },
      baseline: { security_updates: 40, security_update_packages: Array.from({ length: 40 }, (_, i) => ({ name: `pkg${i}`, installed: '1', available: '2' })) },
      software,
    }
    const background: Promise<unknown>[] = []
    const from = w.t.stats.statements
    const res = await callApi(w.env, 'POST', `/api/v1/agents/${a.agentId}/inventory`, { headers: { Authorization: `Bearer ${keyOf('pc-01')}` }, body, background })
    const request = w.t.stats.statements - from
    assert.equal(res.status, 200)
    assert.equal((await json(res)).created, true)
    assert.ok(background.length >= 1, 'the refresh was started')
    await Promise.all(background)
    const total = w.t.stats.statements - from
    process.stdout.write(`# CREATING UPLOAD request ${request}, request + relationship refresh ${total} statements\n`)
    assert.ok(total < 1000, `${total} statements for the upload and its refresh`)
    const nodes = (w.t.raw.prepare('SELECT count(*) AS n FROM topology_nodes WHERE tenant_id = ?').get(w.tenantId) as { n: number }).n
    assert.ok(nodes >= 600, `${nodes} topology nodes after the refresh`)
    assert.equal(await w.env.KV_CACHE.get(`relationships:rebuilding:${w.tenantId}`), null, 'the lock is released')
  } finally { w.t.close() }
})
