// services/coverageFindings.ts on D1 (findingSql, coverageFindings, the uncovered networks) and the assets routes that use it
// (GET /assets/findings, GET /assets?finding=, POST /assets/rescore, POST /assets/:id/rescore, which also call refreshCveAlertScores).
// Expected values come from reading the Postgres SQL of 1d84635: GREATEST, make_interval, btrim, filter, ::int, ::uuid.
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { agents, assetSources, assets, events, integrations, scanResults } from '../db/schema.d1'
import { ASSET_FINDINGS } from '../lib/coverageFindings'
import { REGISTER_KINDS } from '../lib/sourceChecks'
import { findingSql, coverageFindings } from './coverageFindings'
import { planPackageAlerts, type Finding } from '../lib/packageAlerts'
import { loadAlerts, planStatements, runBatches } from './packageAlerts'

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - days * DAY)
const json = async (r: Response) => (await r.json()) as any

async function seedFindings() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const mk = (hostname: string, over: Record<string, unknown> = {}) => seedAsset(t.db, { tenantId, hostname, ...over } as never)
  const ids = {
    retired: await mk('retired', { lifecycle: 'retired', lifecycleAt: ago(10), lastScanned: ago(2), inMyAssets: true, owner: 'o' }),
    notSeen: await mk('not-seen', { inMyAssets: true, owner: 'o', lastScanned: ago(40), deviceType: 'network' }),
    noAgent: await mk('no-agent', { inMyAssets: true, owner: 'o', lastScanned: ago(1), deviceType: 'workstation' }),
    noOwner: await mk('no-owner', { inMyAssets: true, owner: '   ', lastScanned: ago(1), deviceType: 'network' }),
    waiting: await mk('waiting', { createdAt: ago(10), lastScanned: ago(2), deviceType: 'iot' }),
    unidentified: await mk('unknown', { deviceType: 'unknown', lastScanned: ago(3), createdAt: ago(1) }),
    registered: await mk('registered', { inMyAssets: true, owner: 'o', deviceType: 'server', lastScanned: ago(1), endpointInventory: { os: {} }, inventoryCollectedAt: ago(1) }),
  }
  await seedAsset(t.db, { tenantId: other, hostname: 'elsewhere', inMyAssets: true, deviceType: 'workstation', lastScanned: ago(50) })
  return { t, tenantId, other, ids }
}

test('findingSql: each finding counts what its Postgres fragment did (GREATEST, make_interval, btrim, ::uuid, filter), and the list equals the count', async () => {
  const { t, tenantId, ids } = await seedFindings()
  try {
    const r = await coverageFindings(t.db, tenantId)
    assert.deepEqual(r.counts, { retired_active: 1, not_seen: 1, no_agent: 1, not_in_register: 0, no_owner: 1, waiting: 1, unidentified: 1, network: 0 })
    assert.equal(r.register_connected, false)
    assert.deepEqual(r.networks, [])
    const list = async (f: (typeof ASSET_FINDINGS)[number]) => (await t.db.select({ id: assets.assetId }).from(assets).where(and(eq(assets.tenantId, tenantId), findingSql(f)))).map((x) => x.id)
    for (const f of ASSET_FINDINGS) assert.equal((await list(f)).length, r.counts[f], `the list of ${f} equals its count`)
    assert.deepEqual(await list('retired_active'), [ids.retired])
    assert.deepEqual(await list('not_seen'), [ids.notSeen])
    assert.deepEqual(await list('no_agent'), [ids.noAgent])
    assert.deepEqual(await list('no_owner'), [ids.noOwner])
    assert.deepEqual(await list('waiting'), [ids.waiting])
    assert.deepEqual(await list('unidentified'), [ids.unidentified])

    // a register that synced makes shadow IT countable: a sensor-seen computer no record lists
    await t.db.insert(integrations).values({ tenantId, kind: REGISTER_KINDS[0]!, name: 'reg', enabled: true, lastSyncOk: true })
    const r2 = await coverageFindings(t.db, tenantId)
    assert.equal(r2.register_connected, true)
    assert.equal(typeof r2.register_connected, 'boolean')
    assert.equal(r2.counts.not_in_register, 2, 'no-agent (workstation) and registered (server) are seen and listed by nothing')
    assert.equal(r2.counts.not_in_register, (await list('not_in_register')).length)
    await t.db.update(integrations).set({ lastSyncOk: false }).where(eq(integrations.tenantId, tenantId))
    assert.equal((await coverageFindings(t.db, tenantId)).register_connected, false)

    // confirmed: My Assets in service seen by two or more sources (a hand entry does not count)
    await t.db.insert(assetSources).values([
      { assetId: ids.registered, tenantId, sourceKind: 'agent' }, { assetId: ids.registered, tenantId, sourceKind: 'scan', sourceRef: 'a' },
      { assetId: ids.noAgent, tenantId, sourceKind: 'manual' }, { assetId: ids.noAgent, tenantId, sourceKind: 'scan', sourceRef: 'a' },
    ])
    const r3 = await coverageFindings(t.db, tenantId)
    assert.deepEqual(r3.confirmed, { count: 1, total: 4, percent: 25 })
    assert.equal(typeof r3.confirmed.count, 'number')
    // no tenant (a superadmin's platform view): every tenant, no networks
    const all = await coverageFindings(t.db, undefined)
    assert.equal(all.counts.not_seen, 2)
    assert.equal(all.counts.network, 0)
    assert.equal(all.confirmed.total, 5)
  } finally { t.close() }
})

test('networks with assets of yours and no agent are uncovered; one with a recent full scan and an agent listening is not', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    await seedAsset(t.db, { tenantId, hostname: 'p', ipAddress: '10.9.9.5', inMyAssets: true, owner: 'o' })
    await seedAsset(t.db, { tenantId, hostname: 'q', ipAddress: '10.9.9.6', inMyAssets: true, owner: 'o' })
    await seedAsset(t.db, { tenantId, hostname: 'e', ipAddress: '10.8.8.5', inMyAssets: true, owner: 'o' })
    await t.db.insert(scanResults).values([
      { tenantId, scanType: 'active', subnet: '10.9.9.0/24', status: 'completed', startedAt: ago(2), completedAt: ago(2) },
      { tenantId, scanType: 'active', subnet: '10.8.8.0/24', status: 'completed', startedAt: ago(60), completedAt: ago(60) },   // not active in 30 days
      { tenantId, scanType: 'sbom', subnet: '10.7.7.0/24', status: 'completed', startedAt: ago(1) },                              // not a network scan
    ])
    const r = await coverageFindings(t.db, tenantId)
    assert.equal(r.counts.network, 1)
    assert.equal(r.networks.length, 1)
    assert.deepEqual([r.networks[0]!.subnet, r.networks[0]!.gap, r.networks[0]!.assets], ['10.9.9.0/24', 'no_sensor', 2])
    // an agent running on one of the assets is the sensor, not counted among "own" assets
    const host = (await t.db.select().from(assets).where(eq(assets.ipAddress, '10.9.9.5')))[0]!.assetId
    await t.db.insert(agents).values({ tenantId, name: 'ag', apiKeyHash: 'x', hostAssetId: host })
    const r2 = await coverageFindings(t.db, tenantId)
    assert.ok(r2.networks.every((n) => n.assets <= 1))
  } finally { t.close() }
})

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const call = (method: string, path: string, h = headers, body?: unknown) => callApi(env, method, `/api/v1/assets${path}`, { headers: h, body })
  return { t, env, tenantId, call, headers, saHeaders }
}

test('GET /assets/findings and GET /assets?finding= return the JSON the Inventory reads, with the list equal to the count', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const mk = (hostname: string, over: Record<string, unknown> = {}) => seedAsset(w.t.db, { tenantId: w.tenantId, hostname, ...over } as never)
    await mk('stale', { inMyAssets: true, owner: 'o', lastScanned: ago(45), deviceType: 'network' })
    await mk('fine', { inMyAssets: true, owner: 'o', lastScanned: ago(1), deviceType: 'network' })
    await mk('ownerless', { inMyAssets: true, owner: null, lastScanned: ago(1), deviceType: 'network' })
    const res = await w.call('GET', '/findings')
    assert.equal(res.status, 200)
    const body = await json(res)
    assert.deepEqual(body.counts, { retired_active: 0, not_seen: 1, no_agent: 0, not_in_register: 0, no_owner: 1, waiting: 0, unidentified: 0, network: 0 })
    assert.deepEqual(body.confirmed, { count: 0, total: 3, percent: 0 })
    assert.equal(body.register_connected, false)
    assert.deepEqual(body.networks, [])
    const list = await json(await w.call('GET', '?finding=not_seen'))
    assert.equal(list.total, 1)
    assert.deepEqual(list.items.map((i: any) => i.hostname), ['stale'])
    const owners = await json(await w.call('GET', '?finding=no_owner'))
    assert.deepEqual(owners.items.map((i: any) => i.hostname), ['ownerless'])
    assert.equal(owners.total, body.counts.no_owner)
    // a superadmin without a tenant sees every tenant; naming one scopes it
    assert.equal((await json(await w.call('GET', '/findings', w.saHeaders))).counts.not_seen, 1)
    assert.equal((await json(await w.call('GET', `/findings?tenant_id=${crypto.randomUUID()}`, w.saHeaders))).counts.not_seen, 0)
    assert.deepEqual(errors.unexpected([/threat-intel matching failed/]), [])
  } finally { errors.restore(); w.t.close() }
})

test('POST /assets/rescore and POST /assets/:id/rescore refresh the CVE alert scores through refreshCveAlertScores', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const finding: Finding = {
      cveId: 'CVE-1', advisoryId: null, packageType: 'deb', packageName: 'openssl', packageVersion: '1.0', severity: 'high', cvss: 7.5, epss: 0.25,
      fixVersions: ['1.1'], cweIds: [], description: 'd', kev: false, hasCtiMatch: false, tiEventTitles: [], dismissed: false,
    }
    // an internet-facing server whose stored score (1) is below what the scorer gives, with a package alert computed at 1
    const withAlert = async (hostname: string, ip: string) => {
      const assetId = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname, deviceType: 'server', isInternetFacing: true, inMyAssets: true, criticalityScore: 1, ipAddress: ip })
      const plan = planPackageAlerts({ findings: [finding], existing: await loadAlerts(w.t.db, assetId), criticality: 1, newId: () => crypto.randomUUID() })
      await runBatches(w.t.db, planStatements(w.t.db, assetId, plan, [finding], new Date()))
      return assetId
    }
    const scoreOf = async (assetId: string) => Number((await w.t.db.select().from(events).where(eq(events.assetId, assetId)))[0]!.compositeRiskScore)
    const a = await withAlert('srv-a', '10.0.0.4')
    const b = await withAlert('srv-b', '10.0.0.5')
    const before = await scoreOf(a)

    const one = await w.call('POST', `/${a}/rescore`)
    assert.equal(one.status, 200)
    const oneBody = await json(one)
    const crit = (await w.t.db.select().from(assets).where(eq(assets.assetId, a)))[0]!.criticalityScore
    assert.notEqual(crit, 1, 'the scorer raised an internet-facing server')
    assert.deepEqual([oneBody.changed, oneBody.previous, oneBody.current, oneBody.alert_scores_changed], [true, 1, crit, 1])
    assert.ok((await scoreOf(a)) > before, 'the alert took the new criticality at once')
    assert.equal(await scoreOf(b), before, 'the other asset is untouched')

    // the bulk run rescores B (A is current): one more alert moves; a second run finds nothing
    const bulk = await json(await w.call('POST', '/rescore'))
    assert.deepEqual([bulk.alert_scores_changed, typeof bulk.message, bulk.scanned >= 2], [1, 'string', true])
    assert.match(bulk.message, /; 1 CVE alert risk score updated/)
    assert.ok((await scoreOf(b)) > before)
    assert.equal((await json(await w.call('POST', '/rescore?scope=my_assets'))).alert_scores_changed, 0)
    assert.equal((await w.call('POST', `/${crypto.randomUUID()}/rescore`)).status, 404)
    assert.equal((await w.call('POST', '/not-a-uuid/rescore')).status, 400)
    assert.deepEqual(errors.unexpected([/threat-intel matching failed/]), [])
  } finally { errors.restore(); w.t.close() }
})
