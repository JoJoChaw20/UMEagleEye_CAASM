// The agent routes (routes/agents.ts) on D1: the Agents page, registration, policy, updates, the heartbeat and the
// endpoint inventory upload. Expected values come from the Postgres code of fbbbea5 (::text[] identifier arrays,
// `fieldOrigin || jsonb`, ::uuid, ANY lists, the 100-row software inserts, now()).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { agents, assetAddresses, assetDrift, assetIdentifiers, assetSoftware, assets, auditLogs, events, scanResults, tenants } from '../db/schema.d1'
import { MAX_EXTRA_CARD_NETWORKS, storedInventory } from '../lib/endpointInventory'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as Record<string, any>
const KEY = 'agent-key-for-the-test'
const sha = async (s: string) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))).map((b) => b.toString(16).padStart(2, '0')).join('')

before(() => { mock.method(console, 'log', () => {}); mock.method(console, 'warn', () => {}) })
after(() => { mock.restoreAll() })

const NEW_BUILD = '0.1.0+20261201T000000Z.abcd1234'
const OLD_BUILD = '0.1.0+20260101T000000Z.abcd1234'
const bucket = {
  list: async () => ({ objects: [{ key: 'agent-installer/eagleeye-agent-1.0.tar.gz', size: 9, uploaded: new Date() }] }),
  get: async (key: string) => key.endsWith('.manifest.json')
    ? { text: async () => JSON.stringify({ format: 1, kind: 'source', file: 'eagleeye-agent-1.0.tar.gz', build: NEW_BUILD, sha256: 'a'.repeat(64), size: 9, key: 'k', signature: 's' }) }
    : { body: new Blob(['123456789']).stream(), size: 9 },
}

async function world(opts: { bucket?: boolean } = {}) {
  const t = testDb()
  const env = testEnv(t, opts.bucket ? { REPORTS_BUCKET: bucket as never } : {})
  // no background relationship refresh behind the upload (route tests hold this lock)
  const tenantId = await seedTenant(t.db)
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner' })
  const h = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'owner' })
  const root = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const rootH = await authHeaders(env, { userId: root, role: 'superadmin', tenantId: null, username: 'root' })
  const mk = async (over: Partial<typeof agents.$inferInsert> = {}) => {
    const [a] = await t.db.insert(agents).values({ tenantId, name: 'pc-01', apiKeyHash: await sha(KEY), ...over }).returning()
    return a!
  }
  const agentH = { Authorization: `Bearer ${KEY}` }
  return { t, env, tenantId, userId, h, rootH, mk, agentH }
}
type W = Awaited<ReturnType<typeof world>>

// ── The Agents page ───────────────────────────────────────────────────────────────────────────────
test('the agent list shows liveness, the host computer, the policy and ISO dates with the JSON types of Neon', async () => {
  const w = await world()
  try {
    const host = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'host-1', ipAddress: '10.0.0.9', inventoryCollectedAt: new Date() })
    const online = await w.mk({ name: 'online', lastHeartbeat: new Date(), hostAssetId: host, version: '2.6.0', gatewayIp: '10.0.0.9',
      reported: { policy_version: 'old', networks: ['10.0.0.0/24'], build: OLD_BUILD, install: 'source' } })
    await w.mk({ name: 'retired', retiredAt: new Date(), version: '1.0' })
    await w.mk({ name: 'never' })
    const other = await seedTenant(w.t.db)
    await w.t.db.insert(agents).values({ tenantId: other, name: 'foreign', apiKeyHash: 'k' })
    const res = await callApi(w.env, 'GET', '/api/v1/agents', { headers: w.h })
    assert.equal(res.status, 200)
    const list = (await json(res)).agents as Record<string, any>[]
    assert.deepEqual(list.map((a) => a.name).sort(), ['never', 'online', 'retired'])
    const by = Object.fromEntries(list.map((a) => [a.name, a]))
    assert.equal(by.online.status, 'online')
    assert.equal(by.retired.status, 'retired')
    assert.equal(by.never.status, 'offline')
    assert.match(by.online.last_heartbeat, ISO)
    assert.match(by.online.created_at, ISO)
    assert.match(by.retired.retired_at, ISO)
    assert.equal(by.never.last_heartbeat, null)
    assert.deepEqual(by.online.host, { asset_id: host, hostname: 'host-1', ip_address: '10.0.0.9', inventory_collected_at: by.online.host.inventory_collected_at })
    assert.match(by.online.host.inventory_collected_at, ISO)
    assert.equal(by.never.host, null)
    assert.equal(by.online.legacy, false)
    assert.equal(by.retired.legacy, true)
    assert.deepEqual(by.online.networks, ['10.0.0.0/24'])
    assert.equal(by.online.build, OLD_BUILD)
    assert.equal(typeof by.online.policy.in_sync, 'boolean')
    assert.equal(by.online.policy.in_sync, false)
    assert.equal(typeof by.online.policy.managed, 'number')
    assert.deepEqual(by.online.discovery, { role: null, sensor_for: [] })
    assert.deepEqual(by.online.update, { state: 'current', build: OLD_BUILD }, 'no package published: nothing newer')
    // the platform sees every tenant's agents
    const all = (await json(await callApi(w.env, 'GET', '/api/v1/agents', { headers: w.rootH }))).agents
    assert.equal(all.length, 4)
    // one agent, with the last update job (newest started_at first)
    await w.t.db.insert(scanResults).values([
      { agentId: online.agentId, tenantId: w.tenantId, scanType: 'update', status: 'failed', failureReason: 'old', startedAt: new Date(Date.now() - 86_400_000), completedAt: new Date() },
      { agentId: online.agentId, tenantId: w.tenantId, scanType: 'update', status: 'completed', startedAt: new Date(), completedAt: new Date(), networkInfo: { manifest: { build: NEW_BUILD } } },
    ])
    const one = await json(await callApi(w.env, 'GET', `/api/v1/agents/${online.agentId}`, { headers: w.h }))
    assert.equal(one.last_update.status, 'completed')
    assert.equal(one.last_update.build, NEW_BUILD)
    assert.match(one.last_update.started_at, ISO)
    assert.equal((await callApi(w.env, 'GET', `/api/v1/agents/${crypto.randomUUID()}`, { headers: w.h })).status, 404)
    const foreign = (await w.t.db.select().from(agents).where(eq(agents.name, 'foreign')))[0]!
    assert.equal((await callApi(w.env, 'GET', `/api/v1/agents/${foreign.agentId}`, { headers: w.h })).status, 403)
  } finally { w.t.close() }
})

test('register, rename, rotate the key and delete an agent', async () => {
  const w = await world()
  try {
    const made = await callApi(w.env, 'POST', '/api/v1/agents', { headers: w.h, body: { name: ' New one ' } })
    assert.equal(made.status, 201)
    const out = await json(made)
    assert.equal(out.name, 'New one')
    assert.match(out.created_at, ISO)
    assert.ok(out.api_key)
    const id = out.agent_id as string
    const ren = await json(await callApi(w.env, 'PATCH', `/api/v1/agents/${id}`, { headers: w.h, body: { name: 'Renamed' } }))
    assert.deepEqual(ren, { agent_id: id, tenant_id: w.tenantId, name: 'Renamed' })
    assert.deepEqual(await json(await callApi(w.env, 'PATCH', `/api/v1/agents/${id}`, { headers: w.h, body: {} })), { agent_id: id, name: 'Renamed' })
    const oldHash = (await w.t.db.select().from(agents).where(eq(agents.agentId, id)))[0]!.apiKeyHash
    const rot = await callApi(w.env, 'POST', `/api/v1/agents/${id}/rotate-key`, { headers: w.h })
    assert.equal(rot.status, 200)
    const rotated = await json(rot)
    assert.equal(await sha(rotated.api_key), (await w.t.db.select().from(agents).where(eq(agents.agentId, id)))[0]!.apiKeyHash)
    assert.notEqual(oldHash, await sha(rotated.api_key))
    assert.equal((await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'agent.rotate_key'))).length, 1)
    assert.equal((await callApi(w.env, 'POST', '/api/v1/agents/nope/rotate-key', { headers: w.h })).status, 400)
    const retired = await w.mk({ name: 'old', retiredAt: new Date() })
    assert.equal((await callApi(w.env, 'POST', `/api/v1/agents/${retired.agentId}/rotate-key`, { headers: w.h })).status, 400)
    assert.equal((await callApi(w.env, 'DELETE', `/api/v1/agents/${id}`, { headers: w.h })).status, 200)
    assert.equal((await w.t.db.select().from(agents).where(eq(agents.agentId, id))).length, 0)
    assert.equal((await callApi(w.env, 'DELETE', `/api/v1/agents/${id}`, { headers: w.h })).status, 404)
  } finally { w.t.close() }
})

test('policy: read, change a setting, and the role switch', async () => {
  const w = await world()
  try {
    const a = await w.mk({ kind: 'host' })
    const got = await json(await callApi(w.env, 'GET', `/api/v1/agents/${a.agentId}/policy`, { headers: w.h }))
    assert.equal(got.agent_id, a.agentId)
    assert.equal(got.can_edit, true)
    assert.ok(Array.isArray(got.settings) && got.settings.length > 0)
    const key = got.settings[0].key as string
    const spec = got.settings.find((s: any) => s.spec?.type === 'bool')
    assert.ok(spec, 'a boolean setting to flip')
    const patched = await callApi(w.env, 'PATCH', `/api/v1/agents/${a.agentId}/policy`, { headers: w.h, body: { settings: { [spec.key]: !spec.value } } })
    assert.equal(patched.status, 200)
    const out = await json(patched)
    assert.equal(out.settings.find((s: any) => s.key === spec.key).value, !spec.value)
    const stored = (await w.t.db.select().from(agents).where(eq(agents.agentId, a.agentId)))[0]!
    assert.deepEqual((stored.policy as any)[spec.key], !spec.value)
    assert.equal((await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'agent.policy'))).length, 1)
    assert.ok(key)
    assert.equal((await callApi(w.env, 'GET', '/api/v1/agents/x/policy', { headers: w.h })).status, 400)
    assert.equal((await callApi(w.env, 'GET', `/api/v1/agents/${crypto.randomUUID()}/policy`, { headers: w.h })).status, 404)
    const retired = await w.mk({ retiredAt: new Date() })
    assert.equal((await callApi(w.env, 'PATCH', `/api/v1/agents/${retired.agentId}/policy`, { headers: w.h, body: { settings: {} } })).status, 400)
    const viaRole = await callApi(w.env, 'PATCH', `/api/v1/agents/${a.agentId}/policy`, { headers: w.h, body: { roles: { inventory: true } } })
    assert.equal(viaRole.status, 200)
  } finally { w.t.close() }
})

test('the installer routes and an update job', async () => {
  const w = await world({ bucket: true })
  try {
    const inst = await json(await callApi(w.env, 'GET', '/api/v1/agents/installer', { headers: w.h }))
    assert.equal(inst.packages.source.filename, 'eagleeye-agent-1.0.tar.gz')
    assert.match(inst.packages.source.uploaded_at, ISO)
    const dl = await callApi(w.env, 'GET', '/api/v1/agents/installer/download?package=source', { headers: w.h })
    assert.equal(dl.status, 200)
    assert.equal(await dl.text(), '123456789')
    assert.equal((await callApi(w.env, 'GET', '/api/v1/agents/installer/download?package=x', { headers: w.h })).status, 400)

    const a = await w.mk({ kind: 'host', reported: { build: OLD_BUILD, install: 'source' } })
    const listed = (await json(await callApi(w.env, 'GET', '/api/v1/agents', { headers: w.h }))).agents[0]
    assert.equal(listed.update.state, 'available')
    const queued = await callApi(w.env, 'POST', `/api/v1/agents/${a.agentId}/update`, { headers: w.h })
    assert.equal(queued.status, 201)
    const q = await json(queued)
    assert.equal(q.build, NEW_BUILD)
    const [job] = await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, q.scan_id))
    assert.equal(job!.status, 'pending')
    assert.equal((job!.networkInfo as any).from_build, OLD_BUILD)
    // already waiting
    const again = await json(await callApi(w.env, 'POST', `/api/v1/agents/${a.agentId}/update`, { headers: w.h }))
    assert.equal(again.already_queued, true)
    assert.equal(again.scan_id, q.scan_id)
    // the agent downloads the package with its own key while the job waits
    assert.equal((await callApi(w.env, 'GET', `/api/v1/agents/${a.agentId}/package?kind=source`, { headers: w.agentH })).status, 200)
    assert.equal((await callApi(w.env, 'GET', `/api/v1/agents/${a.agentId}/package?kind=nope`, { headers: w.agentH })).status, 400)
    assert.equal((await callApi(w.env, 'GET', `/api/v1/agents/${a.agentId}/package?kind=source`, { headers: { Authorization: 'Bearer wrong' } })).status, 401)
    // the new build checks in: the job completes (the manifest build is read from the job's JSON)
    const hb = await callApi(w.env, 'POST', `/api/v1/agents/${a.agentId}/heartbeat`, { headers: w.agentH, body: { build: NEW_BUILD, install: 'source', policy_version: 'abcd1234' } })
    assert.equal(hb.status, 200)
    const [done] = await w.t.db.select().from(scanResults).where(eq(scanResults.scanId, q.scan_id))
    assert.equal(done!.status, 'completed')
    assert.ok(done!.completedAt instanceof Date)
    assert.equal((await callApi(w.env, 'GET', `/api/v1/agents/${a.agentId}/package?kind=source`, { headers: w.agentH })).status, 409)
    const tooNew = await callApi(w.env, 'POST', `/api/v1/agents/${a.agentId}/update`, { headers: w.h })
    assert.equal(tooNew.status, 409)
    const net = await w.mk({ kind: 'network' })
    assert.equal((await callApi(w.env, 'POST', `/api/v1/agents/${net.agentId}/update`, { headers: w.h })).status, 409)
  } finally { w.t.close() }
})

// ── The heartbeat ─────────────────────────────────────────────────────────────────────────────────
test('the heartbeat stores the report as ISO text, the policy it adopts and the public address', async () => {
  const w = await world()
  try {
    const a = await w.mk({ kind: 'host', config: {} })
    const hb = (body: Record<string, unknown>, headers: Record<string, string> = w.agentH) =>
      callApi(w.env, 'POST', `/api/v1/agents/${a.agentId}/heartbeat`, { headers: { ...headers, 'cf-connecting-ip': '8.8.4.4' }, body })
    assert.equal((await callApi(w.env, 'POST', `/api/v1/agents/${a.agentId}/heartbeat`, { body: {} })).status, 401)
    assert.equal((await hb({}, { Authorization: 'Bearer wrong' })).status, 401)
    const res = await hb({ version: '2.6.1', gateway_ip: '10.0.0.7', default_gateway: '10.0.0.1', kind: 'host', settings: { scanner: true }, capabilities: { scan: true }, policy_version: 'abcd1234', build: OLD_BUILD, install: 'source' })
    assert.equal(res.status, 200)
    const body = await json(res)
    assert.equal(body.ok, true)
    assert.equal(body.policy.local_scans, false)
    assert.equal(typeof body.policy.version, 'string')
    const [row] = await w.t.db.select().from(agents).where(eq(agents.agentId, a.agentId))
    assert.equal(row!.status, 'online')
    assert.equal(row!.version, '2.6.1')
    assert.equal(row!.gatewayIp, '10.0.0.7')
    assert.equal((row!.config as any).default_gateway, '10.0.0.1')
    assert.equal((row!.config as any).adopted_local, true)
    assert.equal((row!.reported as any).policy_version, 'abcd1234')
    assert.match((row!.reported as any).reported_at, ISO)
    assert.equal((row!.reported as any).build, OLD_BUILD)
    const raw = w.t.raw.prepare('SELECT last_heartbeat AS h, public_ip AS ip, public_ip_at AS at FROM agents WHERE agent_id = ?').get(a.agentId) as { h: string; ip: string; at: string }
    assert.match(raw.h, ISO)
    assert.equal(raw.ip, '8.8.4.4')
    assert.match(raw.at, ISO)
    // a second check-in only moves the heartbeat; the address is not rewritten within the hour
    const before = raw.at
    assert.equal((await hb({ version: '2.6.1' })).status, 200)
    assert.equal((w.t.raw.prepare('SELECT public_ip_at AS at FROM agents WHERE agent_id = ?').get(a.agentId) as { at: string }).at, before)
    assert.equal((await callApi(w.env, 'POST', `/api/v1/agents/${crypto.randomUUID()}/heartbeat`, { headers: w.agentH, body: {} })).status, 404)
  } finally { w.t.close() }
})

test('the heartbeat answers a routine check-in from the AgentHub without the database', async () => {
  const w = await world()
  const calls: string[] = []
  const hub = {
    check: async () => { calls.push('check'); return { hit: true, answer: { ok: true, policy: { local_scans: false } } } },
    remember: async () => { calls.push('remember') },
  }
  try {
    const a = await w.mk()
    const env = { ...w.env, AGENT_HUB: { idFromName: () => 'x', get: () => hub } } as never
    const res = await callApi(env, 'POST', `/api/v1/agents/${a.agentId}/heartbeat`, { headers: w.agentH, body: { want_jobs: true } })
    assert.deepEqual(await json(res), { ok: true, policy: { local_scans: false }, scans: [] })
    assert.deepEqual(calls, ['check'])
    assert.equal((w.t.raw.prepare('SELECT last_heartbeat AS h FROM agents').get() as { h: string | null }).h, null, 'the hub writes the time later')
  } finally { w.t.close() }
})

// ── The inventory upload ──────────────────────────────────────────────────────────────────────────
const U1 = '8a3b6f2e-1c4d-4e5f-9a6b-7c8d9e0f1a2b'
const U2 = '1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d'
type Soft = { name: string; version?: string; publisher?: string }
function inventory(over: Record<string, unknown> = {}, software: Soft[] = [{ name: 'Firefox', version: '120', publisher: 'Mozilla' }]) {
  return {
    schema: 1, platform: 'linux', collected_at: new Date().toISOString(),
    identity: { hostname: 'pc-01', machine_id: '0123456789abcdef0123456789abcdef' },
    hardware: { manufacturer: 'Dell', form_factor: 'desktop', model: 'OptiPlex 7090' },
    os: { role: 'workstation' },
    network: { primary_ip: '10.0.0.5', interfaces: [{ name: 'eth0', mac: 'a4:bb:cc:dd:ee:01', physical: true, ipv4: ['10.0.0.5'] }], listening: [] },
    software, ...over,
  }
}
const upload = (w: W, agentId: string, body: unknown, headers: Record<string, string> = w.agentH) =>
  callApi(w.env, 'POST', `/api/v1/agents/${agentId}/inventory`, { headers, body })
const bulkSoftware = (n: number, prefix: string): Soft[] => Array.from({ length: n }, (_, i) => ({ name: `${prefix}-${i}`, version: '1.0', publisher: 'Pub' }))
const softCount = (w: W, assetId: string) => (w.t.raw.prepare('SELECT count(*) AS n FROM asset_software WHERE asset_id = ?').get(assetId) as { n: number }).n

test('an inventory over 1.5 MB keeps its identity and loses its longest lists, marked; a normal one is stored as sent', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const normal = inventory({ security: { local_admins: ['alice'] }, patches: { hotfixes: ['KB1'] } })
    const r0 = await upload(w, a.agentId, normal)
    assert.equal(r0.status, 200)
    const [n] = await w.t.db.select().from(assets).where(eq(assets.assetId, (await json(r0)).asset_id))
    const nInv = n!.endpointInventory as any
    assert.equal(nInv.truncated, undefined); assert.deepEqual(nInv.security, { local_admins: ['alice'] }); assert.deepEqual(nInv.patches, { hotfixes: ['KB1'] })
    // a normal inventory is stored as the server builds it, byte for byte (no key added, none reordered)
    const raw = (w.t.raw.prepare('SELECT endpoint_inventory AS e FROM assets WHERE asset_id = ?').get(n!.assetId) as { e: string }).e
    assert.equal(raw, JSON.stringify(storedInventory(normal as any)))
    const b = await w.mk()
    const huge = inventory({ network: { primary_ip: '10.0.0.6', interfaces: [{ name: 'eth0', mac: 'a4:bb:cc:dd:ee:02', physical: true, ipv4: ['10.0.0.6'] }],
      listening: Array.from({ length: 5000 }, (_, i) => ({ port: i, process: 'p'.repeat(300) })) },
      identity: { hostname: 'pc-02', machine_id: 'fedcba9876543210fedcba9876543210' },
      extra: Array.from({ length: 4500 }, (_, i) => ({ k: i, v: 'x'.repeat(400) })) })
    assert.ok(Buffer.byteLength(JSON.stringify(huge)) > 2_500_000)
    const r = await upload(w, b.agentId, huge)
    assert.equal(r.status, 200)
    const [row] = await w.t.db.select().from(assets).where(eq(assets.assetId, (await json(r)).asset_id))
    const inv = row!.endpointInventory as any
    assert.ok(Buffer.byteLength(JSON.stringify(inv)) <= 1_500_000)
    assert.equal(inv.truncated, true)
    assert.equal(inv.identity.hostname, 'pc-02'); assert.equal(inv.network.interfaces.length, 1); assert.equal(inv.network.primary_ip, '10.0.0.6')
    assert.ok(inv.truncated_fields.extra.original === 4500)
  } finally { w.t.close() }
})

test('posture is judged on the whole inventory: a volume list cut to fit does not read as all protected', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const volumes = Array.from({ length: 5000 }, (_, i) => ({ drive: `V${i}:`, protection: i === 4999 ? 'off' : 'on', pad: 'p'.repeat(400) }))
    const r = await upload(w, a.agentId, inventory({ security: { disk_encryption: volumes } }))
    assert.equal(r.status, 200)
    const [row] = await w.t.db.select().from(assets).where(eq(assets.assetId, (await json(r)).asset_id))
    const inv = row!.endpointInventory as any
    assert.equal(inv.truncated, true)
    assert.ok(inv.security.disk_encryption.length < 4999, 'the stored list lost its last, unprotected volume')
    const checks = ((row as any).postureChecks ?? []) as { id: string; state: string }[]
    assert.equal(checks.find((c) => c.id === 'disk_encryption')?.state, 'bad')
  } finally { w.t.close() }
})

test('an inventory whose identity fields alone pass 1.5 MB is refused with a 413 and changes nothing', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const r = await upload(w, a.agentId, inventory({ identity: { hostname: 'pc-03', blob: 'x'.repeat(1_800_000) } }))
    assert.equal(r.status, 413)
    assert.match((await json(r)).detail, /too large/)
    assert.equal((w.t.raw.prepare('SELECT count(*) AS n FROM assets').get() as { n: number }).n, 0)
    assert.equal(softCount(w, '00000000-0000-0000-0000-000000000000'), 0)
  } finally { w.t.close() }
})

test('an inventory creates the asset, stores the facts, and the next one matches it and syncs the software by diff', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const first = await upload(w, a.agentId, inventory())
    assert.equal(first.status, 200)
    const out = await json(first)
    assert.equal(out.created, true)
    assert.equal(out.matched_by, null)
    assert.deepEqual(out.different_hardware, [])
    assert.deepEqual(out.software, { added: 1, removed: 0, unchanged: 0 })
    const assetId = out.asset_id as string
    const [asset] = await w.t.db.select().from(assets).where(eq(assets.assetId, assetId))
    assert.equal(asset!.inMyAssets, true)
    assert.equal(asset!.source, 'agent')
    assert.equal(asset!.deviceType, 'workstation')
    assert.equal(asset!.ipAddress, '10.0.0.5')
    assert.equal(asset!.hostname, 'pc-01')
    assert.ok(asset!.inventoryCollectedAt instanceof Date)
    assert.ok(asset!.endpointInventory && !('software' in (asset!.endpointInventory as object)))
    assert.equal(typeof asset!.criticalityScore, 'number')
    assert.equal((await w.t.db.select().from(agents).where(eq(agents.agentId, a.agentId)))[0]!.hostAssetId, assetId)
    const ids = await w.t.db.select().from(assetIdentifiers).where(eq(assetIdentifiers.assetId, assetId))
    assert.deepEqual(ids.map((i) => `${i.kind}:${i.value}`).sort(), ['mac:a4:bb:cc:dd:ee:01', 'os_install_id:0123456789abcdef0123456789abcdef'])
    assert.equal((await w.t.db.select().from(assetAddresses).where(eq(assetAddresses.assetId, assetId))).length, 1)
    assert.deepEqual((w.env.ADVISORY_QUEUE.sent as { type?: string }[]).filter((m) => m.type === 'drift_check'), [{ type: 'drift_check', assetId, agentId: a.agentId }])
    const softRows = await w.t.db.select().from(assetSoftware).where(eq(assetSoftware.assetId, assetId))
    assert.equal(softRows.length, 1)
    assert.match(softRows[0]!.firstSeen.toISOString(), ISO)

    // the same machine again, with Firefox updated, Chrome new and nothing else: matched by the bound agent
    const second = await json(await upload(w, a.agentId, inventory({}, [{ name: 'Firefox', version: '121', publisher: 'Mozilla' }, { name: 'Chrome', version: '1' }])))
    assert.equal(second.created, false)
    assert.equal(second.matched_by, 'bound')
    assert.equal(second.asset_id, assetId)
    assert.deepEqual(second.software, { added: 2, removed: 1, unchanged: 0 })
    assert.deepEqual((await w.t.db.select().from(assetSoftware).where(eq(assetSoftware.assetId, assetId))).map((s) => `${s.name}:${s.version}`).sort(), ['Chrome:1', 'Firefox:121'])
    // the drift history records the change (history only, no alert)
    const drift = await w.t.db.select().from(assetDrift).where(eq(assetDrift.assetId, assetId))
    assert.deepEqual(drift.map((d) => [d.field, d.fromValue, d.toValue, d.outcome]).sort(), [['software', 'Firefox 120', 'Firefox 121', 'recorded'], ['software', null, 'Chrome 1', 'recorded']].sort())
    assert.ok(drift.every((d) => d.at instanceof Date))
    const third = await json(await upload(w, a.agentId, inventory({}, [{ name: 'Firefox', version: '121', publisher: 'Mozilla' }, { name: 'Chrome', version: '1' }])))
    assert.deepEqual(third.software, { added: 0, removed: 0, unchanged: 2 })
    assert.equal((await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))).length, 1)
    // the agent's seen-by line and the unchanged hostname
    assert.equal((w.t.raw.prepare("SELECT count(*) AS n FROM asset_sources WHERE asset_id = ? AND source_kind = 'agent'").get(assetId) as { n: number }).n, 1)
    assert.equal((await w.t.db.select().from(events).where(eq(events.assetId, assetId))).length, 0)
  } finally { w.t.close() }
})

test('an inventory binds by serial (case-insensitive), keeps person-set fields and merges the field origin', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const origin = { owner: { from: 'manual', at: '2026-01-01T00:00:00.000Z' }, serial_number: { from: 'scan', at: '2026-01-01T00:00:00.000Z' } }
    const existing = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'other-name', ipAddress: '10.7.7.7', serialNumber: 'sn-abc123', fieldOrigin: origin, hostKey: null })
    const res = await json(await upload(w, a.agentId, inventory({ identity: { hostname: 'pc-01', serial_number: 'SN-ABC123' } })))
    assert.equal(res.created, false)
    assert.equal(res.matched_by, 'serial')
    assert.equal(res.asset_id, existing)
    const [asset] = await w.t.db.select().from(assets).where(eq(assets.assetId, existing))
    assert.equal(asset!.hostname, 'other-name', 'a hostname already there is kept')
    assert.equal(asset!.deviceType, 'workstation')
    assert.equal(asset!.inMyAssets, true, 'the first binding adds it to My Assets')
    const fo = asset!.fieldOrigin as Record<string, any>
    assert.deepEqual(fo.owner, origin.owner, 'a key the agent did not write stays')
    assert.equal(fo.model.from, 'agent')
    assert.match(fo.model.at, ISO)
    assert.equal(asset!.model, 'OptiPlex 7090')
  } finally { w.t.close() }
})

test('an inventory of another hardware UUID on the same name and address is kept apart and reported', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const clone = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'pc-01', ipAddress: '10.0.0.5', macAddress: 'a4:bb:cc:dd:ee:01', hostKey: 'pc-01' })
    await w.t.db.insert(assetIdentifiers).values({ assetId: clone, tenantId: w.tenantId, kind: 'hardware_uuid', value: U1, source: 'agent' })
    const res = await json(await upload(w, a.agentId, inventory({ identity: { hostname: 'pc-01', smbios_uuid: U2 } })))
    assert.equal(res.created, true)
    assert.notEqual(res.asset_id, clone)
    assert.deepEqual(res.different_hardware, [clone])
    // the same hardware UUID (found in both byte orders) is the same machine
    const b = await w.mk({ name: 'second-agent' })
    const again = await json(await upload(w, b.agentId, inventory({ identity: { hostname: 'renamed', smbios_uuid: U2.toUpperCase() }, network: { primary_ip: '10.0.0.77', interfaces: [] } })))
    assert.equal(again.matched_by, 'hardware_uuid')
    assert.equal(again.asset_id, res.asset_id)
  } finally { w.t.close() }
})

test('an inventory with 150 addresses and 64 interfaces still binds (lists over 100 values)', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const target = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'wanted', ipAddress: '10.9.29.149' })
    const nics = Array.from({ length: 30 }, (_, i) => ({ name: `eth${i}`, mac: `a4:bb:cc:00:${(i >> 4).toString(16)}${(i & 15).toString(16)}:01`, physical: true,
      ipv4: Array.from({ length: 5 }, (_, j) => `10.9.${i}.${j + 1 + (i === 29 && j === 4 ? 144 : 0)}`) }))
    const res = await upload(w, a.agentId, inventory({ network: { primary_ip: '10.9.0.1', interfaces: nics, listening: [] } }))
    assert.equal(res.status, 200)
    assert.equal((await json(res)).asset_id, target, 'matched by one of the 150 addresses')
  } finally { w.t.close() }
})

test('an inventory from a phone agent retires the earlier agents of that phone', async () => {
  const w = await world()
  try {
    const first = await w.mk({ kind: 'mobile', name: 'phone-1' })
    const body = inventory({ platform: 'android', os: { role: 'mobile' }, hardware: { form_factor: 'phone' } })
    const r1 = await json(await upload(w, first.agentId, body))
    const second = await w.mk({ kind: 'mobile', name: 'phone-2' })
    const r2 = await json(await upload(w, second.agentId, body))
    assert.equal(r2.asset_id, r1.asset_id)
    const rows = await w.t.db.select().from(agents)
    const retired = Object.fromEntries(rows.map((r) => [r.name, r.retiredAt]))
    assert.ok(retired['phone-1'] instanceof Date)
    assert.equal(retired['phone-2'], null)
  } finally { w.t.close() }
})

test('an inventory is refused without a key, with a wrong key, without an address, or for an agent with no tenant', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const a = await w.mk()
    assert.equal((await callApi(w.env, 'POST', `/api/v1/agents/${a.agentId}/inventory`, { body: inventory() })).status, 401)
    assert.equal((await upload(w, a.agentId, inventory(), { Authorization: 'Bearer wrong' })).status, 401)
    assert.equal((await upload(w, crypto.randomUUID(), inventory())).status, 404)
    assert.equal((await upload(w, a.agentId, inventory({ network: { primary_ip: null, interfaces: [] } }))).status, 400)
    const orphan = await w.mk({ tenantId: null })
    assert.equal((await upload(w, orphan.agentId, inventory())).status, 400)
    assert.deepEqual(errors.messages, [])
  } finally { errors.restore(); w.t.close() }
})

test('an inventory upload of 800 packages replaces the asset\'s software in one batch under 1000 statements', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const first = await json(await upload(w, a.agentId, inventory({}, bulkSoftware(800, 'old'))))
    assert.deepEqual(first.software, { added: 800, removed: 0, unchanged: 0 })
    const assetId = first.asset_id as string
    // 800 new packages: the old 800 are removed, 100 stay
    const next = [...bulkSoftware(100, 'old'), ...bulkSoftware(700, 'new')]
    const from = w.t.stats.statements
    const res = await json(await upload(w, a.agentId, inventory({}, next)))
    const used = w.t.stats.statements - from
    assert.deepEqual(res.software, { added: 700, removed: 700, unchanged: 100 })
    assert.ok(used < 100, `${used} statements for the whole request`)
    assert.equal(softCount(w, assetId), 800)
    assert.equal((w.t.raw.prepare("SELECT count(*) AS n FROM asset_software WHERE asset_id = ? AND name LIKE 'new-%'").get(assetId) as { n: number }).n, 700)
    // the drift history is capped and still one request
    assert.equal((await w.t.db.select().from(assetDrift).where(eq(assetDrift.assetId, assetId))).length, 50)
  } finally { w.t.close() }
})

test('the largest inventory (5,000 packages, 5,000 replaced, 5,000 listening ports, 64 interfaces) stays far under 1000 statements for the whole request', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const first = await json(await upload(w, a.agentId, inventory({}, bulkSoftware(5000, 'old'))))
    const assetId = first.asset_id as string
    assert.equal(softCount(w, assetId), 5000)
    // a Windows build and a Linux updates list ride on the same upload: their alert checks run in the same request
    const nics = Array.from({ length: 63 }, (_, i) => ({ name: `n${i}`, mac: `a4:bb:cc:00:${(i >> 4).toString(16)}${(i & 15).toString(16)}:01`, physical: true, ipv4: [`10.1.${i}.1`] }))
    const listening = Array.from({ length: 5000 }, (_, i) => ({ port: i + 1, proto: 'tcp', process: `p${i}` }))
    const big = inventory({
      network: { primary_ip: '10.0.0.5', interfaces: [{ name: 'eth0', mac: 'a4:bb:cc:dd:ee:01', physical: true, ipv4: ['10.0.0.5'] }, ...nics], listening },
      baseline: { security_updates: 40, security_update_packages: Array.from({ length: 40 }, (_, i) => ({ name: `pkg${i}`, installed: '1', available: '2' })) },
    }, bulkSoftware(5000, 'new'))
    const from = w.t.stats.statements
    const res = await upload(w, a.agentId, big)
    const used = w.t.stats.statements - from
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.deepEqual(out.software, { added: 5000, removed: 5000, unchanged: 0 })
    assert.ok(used < 100, `${used} statements for the whole request (5,000 packages in, 5,000 out)`)
    assert.equal(softCount(w, assetId), 5000)
    assert.equal((w.t.raw.prepare("SELECT count(*) AS n FROM asset_software WHERE asset_id = ? AND name LIKE 'old-%'").get(assetId) as { n: number }).n, 0)
    // the Linux updates alert opened in the same request, with its 40 packages
    const alert = (await w.t.db.select().from(events).where(eq(events.assetId, assetId))).filter((e) => e.eventType === 'os_patch_missing')
    assert.equal(alert.length, 1)
    assert.equal((alert[0]!.details as any).packages.length, 40)
    // the stored inventory keeps its caps
    const stored = (await w.t.db.select().from(assets).where(eq(assets.assetId, assetId)))[0]!.endpointInventory as any
    assert.equal(stored.network.listening.length, 500)
    assert.equal(stored.network.interfaces.length, 64)
    const ids = (w.t.raw.prepare('SELECT count(*) AS n FROM asset_identifiers WHERE asset_id = ?').get(assetId) as { n: number }).n
    assert.ok(ids >= 64)
  } finally { w.t.close() }
})

test('a CREATING upload at the real maxima (5,000 packages, 5,000 listening ports, 64 interfaces x 32 addresses) stays far under 1000 statements', async () => {
  // The background relationship refresh a creating upload starts (refreshRelationshipsLater) is held off by the lock
  // world() sets; its statement budget runs Task 8's inference and is covered there.
  const w = await world()
  try {
    const a = await w.mk()
    const nics = Array.from({ length: 64 }, (_, i) => ({ name: `n${i}`, mac: `a4:bb:cc:00:${(i >> 4).toString(16)}${(i & 15).toString(16)}:01`, physical: true,
      ipv4: Array.from({ length: 32 }, (_, j) => `10.${i}.${j}.1`) }))
    const listening = Array.from({ length: 5000 }, (_, i) => ({ port: i + 1, proto: 'tcp', process: `p${i}` }))
    const big = inventory({
      network: { primary_ip: '10.0.0.1', interfaces: nics, listening },
      baseline: { security_updates: 40, security_update_packages: Array.from({ length: 40 }, (_, i) => ({ name: `pkg${i}`, installed: '1', available: '2' })) },
    }, bulkSoftware(5000, 'new'))
    const from = w.t.stats.statements
    const res = await upload(w, a.agentId, big)
    const used = w.t.stats.statements - from
    assert.equal(res.status, 200)
    const out = await json(res)
    assert.equal(out.created, true)
    assert.deepEqual(out.software, { added: 5000, removed: 0, unchanged: 0 })
    process.stdout.write(`# CREATING ${used}\n`)
    assert.ok(used < 100, `${used} statements for the creating request`)
    assert.equal(softCount(w, out.asset_id), 5000)
    // the primary address plus one per further network its cards are on, capped (extraCardAddresses)
    assert.equal((await w.t.db.select().from(assetAddresses).where(eq(assetAddresses.assetId, out.asset_id))).length,
      1 + MAX_EXTRA_CARD_NETWORKS)
  } finally { w.t.close() }
})

test('a computer with cards on two networks gets a current address on each (a device on both, as its agent is)', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const twoCards = inventory({
      network: { primary_ip: '192.168.36.50', interfaces: [
        { name: 'ens33', mac: '00:0c:29:04:6c:77', physical: true, ipv4: ['192.168.36.50'] },
        { name: 'ens37', mac: '00:0c:29:04:6c:81', physical: true, ipv4: ['192.168.217.135'] },
      ], listening: [] },
    })
    const out = await json(await upload(w, a.agentId, twoCards))
    const rows = await w.t.db.select().from(assetAddresses).where(eq(assetAddresses.assetId, out.asset_id))
    assert.deepEqual(rows.filter(r => !r.endedAt).map(r => r.ipAddress).sort(), ['192.168.217.135', '192.168.36.50'])
    assert.equal(rows.find(r => r.ipAddress === '192.168.217.135')?.macAddress, '00:0c:29:04:6c:81')
    // the next upload refreshes them, it does not end one for the other
    await upload(w, a.agentId, twoCards)
    const again = await w.t.db.select().from(assetAddresses).where(eq(assetAddresses.assetId, out.asset_id))
    assert.equal(again.filter(r => !r.endedAt).length, 2)
    assert.equal(again.length, 2)
  } finally { w.t.close() }
})

test('an inventory with a Linux updates list opens its alert and stores the baseline in the same request', async () => {
  const w = await world()
  try {
    const a = await w.mk()
    const res = await upload(w, a.agentId, inventory({
      platform: 'linux', baseline: { security_updates: 1, security_update_packages: [{ name: 'git', installed: '1', available: '2' }] },
    }))
    assert.equal(res.status, 200)
    const assetId = (await json(res)).asset_id as string
    const ev = await w.t.db.select().from(events).where(eq(events.assetId, assetId))
    assert.deepEqual(ev.filter((e) => e.eventType === 'os_patch_missing').map((e) => e.severity), ['high'])
    const [asset] = await w.t.db.select().from(assets).where(eq(assets.assetId, assetId))
    assert.ok(asset!.securityBaseline, 'the baseline is stored with the facts')
    assert.ok(tenants)
  } finally { w.t.close() }
})
