// Discovery sensors (services/discoverySensor.ts) on D1. Expected values come from the Postgres code of e2e48f7
// (->'hardware'->>'form_factor', inArray lists, the weekly-scan window gte(completedAt, now - 7 days), multi-row insert).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { agents, discoverySensors, scanResults, tenants } from '../db/schema.d1'
import { chooseSensor, discoveryRoles, queueWeeklyScans, refreshSensors, sensorNetworksOf, sensorsOf } from './discoverySensor'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const ago = (ms: number) => new Date(Date.now() - ms)
const DAY = 86400_000

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db, { discoverySensor: true, weeklyNetworkScan: true })
  const mk = async (name: string, host: Record<string, unknown> | null, over: Partial<typeof agents.$inferInsert> = {}, networks = ['10.0.0.0/24']) => {
    const hostAssetId = host ? await seedAsset(t.db, { tenantId, hostname: name, ipAddress: '10.0.0.7', endpointInventory: host }) : null
    return (await t.db.insert(agents).values({ tenantId, name, apiKeyHash: 'k', hostAssetId, lastHeartbeat: ago(10_000),
      reported: { networks, settings: {}, capabilities: {}, policy_version: 'v' }, gatewayIp: '10.0.0.7', ...over }).returning())[0]!
  }
  return { t, tenantId, mk }
}

test('refreshSensors picks the best computer per network, keeps it, and drops networks nobody is on', async () => {
  const w = await world()
  try {
    const laptop = await w.mk('laptop', { hardware: { form_factor: 'laptop' }, os: {} })
    const server = await w.mk('server', { hardware: { form_factor: 'server' }, os: { role: 'server' } })
    assert.equal(await refreshSensors(w.t.db, null, w.tenantId), true, 'first choice')
    let sensors = await sensorsOf(w.t.db, w.tenantId)
    assert.deepEqual(sensors, [{ network: '10.0.0.0/24', agent_id: server.agentId, manual_agent_id: null }])
    const stored = (await w.t.db.select().from(discoverySensors))[0]!
    assert.ok(stored.updatedAt instanceof Date)
    assert.equal(await refreshSensors(w.t.db, null, w.tenantId), false, 'nothing changed')
    // the server leaves the network: the laptop takes over
    await w.t.db.update(agents).set({ gatewayIp: null, reported: { networks: [], settings: {}, capabilities: {}, policy_version: 'v' } }).where(eq(agents.agentId, server.agentId))
    assert.equal(await refreshSensors(w.t.db, null, w.tenantId), true, 'laptop takes over')
    assert.equal((await sensorsOf(w.t.db, w.tenantId))[0]!.agent_id, laptop.agentId)
    // nobody on it any more: the row goes
    await w.t.db.update(agents).set({ retiredAt: new Date() }).where(eq(agents.tenantId, w.tenantId))
    assert.equal(await refreshSensors(w.t.db, null, w.tenantId), true, 'all retired')
    assert.deepEqual(await sensorsOf(w.t.db, w.tenantId), [])
    // discovery off: nothing is chosen
    await w.t.db.update(tenants).set({ discoverySensor: false }).where(eq(tenants.tenantId, w.tenantId))
    assert.equal(await refreshSensors(w.t.db, null, w.tenantId), false)
  } finally { w.t.close() }
})

test('a person chooses a sensor; a network without one refuses; giving it back keeps the standing choice', async () => {
  const w = await world()
  try {
    const a = await w.mk('a', { hardware: { form_factor: 'server' }, os: { role: 'server' } })
    const b = await w.mk('b', { hardware: { form_factor: 'desktop' }, os: {} })
    await refreshSensors(w.t.db, null, w.tenantId)
    await assert.rejects(chooseSensor(w.t.db, null, w.tenantId, '10.9.9.0/24', b.agentId, 'u'), /no discovery sensor/)
    const user = await seedUserFor(w)
    await chooseSensor(w.t.db, null, w.tenantId, '10.0.0.0/24', b.agentId, user)
    const [s] = await sensorsOf(w.t.db, w.tenantId)
    assert.deepEqual(s, { network: '10.0.0.0/24', agent_id: b.agentId, manual_agent_id: b.agentId })
    const row = (await w.t.db.select().from(discoverySensors))[0]!
    assert.equal(row.chosenBy, user)
    await chooseSensor(w.t.db, null, w.tenantId, '10.0.0.0/24', null, user)
    assert.equal((await sensorsOf(w.t.db, w.tenantId))[0]!.manual_agent_id, null)
    assert.ok(a)
  } finally { w.t.close() }
})
async function seedUserFor(w: Awaited<ReturnType<typeof world>>) {
  const { seedUser } = await import('../db/testing/seed')
  return seedUser(w.t.db, { tenantId: w.tenantId, role: 'tenant_superadmin' })
}

test('roles and sensor networks of many agents (a list over 100 ids)', async () => {
  const w = await world()
  try {
    const sensor = await w.mk('sensor', { hardware: { form_factor: 'server' }, os: { role: 'server' } })
    await refreshSensors(w.t.db, null, w.tenantId)
    const ids: string[] = []
    for (let i = 0; i < 130; i++) ids.push(newId130(i))
    const rowsIn = [{ agentId: sensor.agentId, tenantId: w.tenantId, reported: { networks: ['10.0.0.0/24'] }, gatewayIp: '10.0.0.7' },
      { agentId: 'other-agent', tenantId: w.tenantId, reported: { networks: ['10.0.0.0/24'] }, gatewayIp: '10.0.0.8' },
      { agentId: 'lonely', tenantId: w.tenantId, reported: { networks: ['172.16.0.0/24'] }, gatewayIp: null },
      { agentId: 'no-tenant', tenantId: null, reported: {}, gatewayIp: null }]
    const roles = await discoveryRoles(w.t.db, rowsIn)
    assert.equal(roles.get(sensor.agentId), 'sensor')
    assert.equal(roles.get('other-agent'), 'other')
    assert.equal(roles.get('lonely'), null)
    assert.equal(roles.get('no-tenant'), null)
    const nets = await sensorNetworksOf(w.t.db, [sensor.agentId, ...ids])
    assert.deepEqual([...nets.entries()], [[sensor.agentId, ['10.0.0.0/24']]])
    assert.equal((await sensorNetworksOf(w.t.db, [])).size, 0)
  } finally { w.t.close() }
})
const newId130 = (i: number) => `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`

test('queueWeeklyScans queues each due network once, skips recent, waiting and too-large networks, and many at once', async () => {
  const w = await world()
  try {
    const agent = await w.mk('sensor', null)
    const rows = ['10.0.0.0/24', '10.0.1.0/24', '10.0.2.0/24', '10.0.3.0/24', '10.0.4.0/16', '10.0.5.0/20', '10.0.6.0/19']
    for (const network of rows) await w.t.db.insert(discoverySensors).values({ tenantId: w.tenantId, network, agentId: agent.agentId }).onConflictDoNothing()
    // only one sensor row per tenant+network; one tenant here
    const sc = (subnet: string, over: Partial<typeof scanResults.$inferInsert>) => w.t.db.insert(scanResults).values({
      agentId: agent.agentId, tenantId: w.tenantId, scanType: 'active', subnet, hostsDiscovered: 0, rawResults: [], ...over })
    await sc('10.0.0.0/24', { status: 'completed', completedAt: ago(2 * DAY) })      // recent: skip
    await sc('10.0.1.0/24', { status: 'completed', completedAt: ago(8 * DAY) })      // old: due
    await sc('10.0.2.0/24', { status: 'pending' })                                    // waiting: skip
    await sc('10.0.3.0/24', { status: 'running' })                                    // waiting: skip
    const queued = await queueWeeklyScans(w.t.db, null)
    assert.equal(queued, 2, '10.0.1.0/24 and 10.0.5.0/20 (a /20 is the largest); the /16 and the /19 are left to listening')
    const made = (await w.t.db.select().from(scanResults).where(eq(scanResults.status, 'pending'))).filter((s) => (s.networkInfo as { trigger?: string } | null)?.trigger === 'weekly')
    assert.deepEqual(made.map((s) => s.subnet).sort(), ['10.0.1.0/24', '10.0.5.0/20'])
    for (const m of made) {
      assert.equal(m.scanType, 'active'); assert.equal(m.agentId, agent.agentId); assert.equal(m.hostsDiscovered, 0)
      assert.deepEqual(m.rawResults, []); assert.ok(m.startedAt instanceof Date)
    }
    assert.equal(await queueWeeklyScans(w.t.db, null), 0, 'now all are waiting')
    // switched off per tenant
    await w.t.db.update(tenants).set({ weeklyNetworkScan: false }).where(eq(tenants.tenantId, w.tenantId))
    assert.equal(await queueWeeklyScans(w.t.db, null), 0)
  } finally { w.t.close() }
})

test('queueWeeklyScans with 300 networks queues all of them in few statements', async () => {
  const w = await world()
  try {
    const agent = await w.mk('sensor', null)
    const values = Array.from({ length: 300 }, (_, i) => `('${w.tenantId}', '10.${i >> 8}.${i & 255}.0/24', '${agent.agentId}')`)
    w.t.raw.exec(`INSERT INTO discovery_sensors (tenant_id, network, agent_id) VALUES ${values.join(',')}`)
    const from = w.t.stats.statements
    assert.equal(await queueWeeklyScans(w.t.db, null), 300)
    const used = w.t.stats.statements - from
    assert.ok(used < 10, `${used} statements for 300 queued scans`)
    assert.equal((await w.t.db.select().from(scanResults)).length, 300)
  } finally { w.t.close() }
})
void ISO
