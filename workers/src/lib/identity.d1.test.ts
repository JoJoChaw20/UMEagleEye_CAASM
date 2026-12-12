// Asset identity on D1 (lib/identity.ts) and the routes that resolve it: manual add (POST /assets with an
// address or a MAC) and the CSV import. Expected values come from the Postgres SQL of 53e9740.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { assetAddresses, assetIdentifiers, assetSources, assets } from '../db/schema.d1'
import { prefetchIdentity, resolveAssetIdentity } from './identity'

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - DAY * days)
const json = async (r: Response) => (await r.json()) as any
// what other areas still log until they are ported
const PENDING_AREAS = [/threat-intel matching failed/, /alert follow-up failed/, /closing the/]
const NET = '10.0.0.0/24'

test('resolveAssetIdentity follows the rules in order, with the most recent sighting first', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const A = await seedAsset(d, { tenantId: tenant, hostname: 'alpha', hostKey: 'alpha-key', ipAddress: '10.0.0.1' })
    const B = await seedAsset(d, { tenantId: tenant, hostname: 'beta', ipAddress: '10.0.0.2', createdAt: ago(10) })
    const C = await seedAsset(d, { tenantId: tenant, hostname: 'gamma' })
    const D = await seedAsset(d, { tenantId: tenant, hostname: 'delta' })
    const E = await seedAsset(d, { tenantId: tenant, hostname: 'epsilon', ipAddress: '10.0.0.5' })
    const addr = async (assetId: string, ip: string, mac: string | null, over: Partial<typeof assetAddresses.$inferInsert> = {}) =>
      (await d.insert(assetAddresses).values({ assetId, tenantId: tenant, networkKey: NET, ipAddress: ip, macAddress: mac, ...over }).returning())[0]!
    await addr(A, '10.0.0.1', 'a4:00:00:00:00:01', { lastSeen: ago(5) })
    const aB = await addr(B, '10.0.0.2', 'a4:00:00:00:00:01', { lastSeen: ago(1) })       // the same card, seen more recently
    await addr(E, '10.0.0.5', null, { lastSeen: ago(2) })
    await addr(A, '10.0.0.77', 'a4:00:00:00:00:0a', { endedAt: ago(3), lastSeen: ago(3) }) // an ended address with a card of its own
    await d.insert(assetIdentifiers).values([
      { assetId: C, tenantId: tenant, kind: 'mac', value: 'a4:00:00:00:00:09', source: 'agent' },
      { assetId: D, tenantId: tenant, kind: 'mac', value: 'a4:00:00:00:00:0b', source: 'integration' },
    ])
    const resolve = (over: Partial<Parameters<typeof resolveAssetIdentity>[1]>) =>
      resolveAssetIdentity(d, { tenantId: tenant, ip: '10.0.0.99', rawMac: null, hostKey: null, isManualSource: false, networkKey: NET, ...over })

    // rule 1: a global MAC, any network; two assets hold it: the more recent address wins
    const r1 = await resolve({ rawMac: 'A4-00-00-00-00-01' })
    assert.deepEqual([r1.rule, r1.assetId, r1.mac, r1.macClass], [1, B, 'a4:00:00:00:00:01', 'global'])
    assert.equal(r1.currentAddress!.addressId, aB.addressId)
    // rule 1-agent, 1-past, 1-listed
    assert.deepEqual([(await resolve({ rawMac: 'a4:00:00:00:00:09' })).rule, (await resolve({ rawMac: 'a4:00:00:00:00:09' })).assetId], ['1-agent', C])
    const past = await resolve({ rawMac: 'a4:00:00:00:00:0a' })
    assert.deepEqual([past.rule, past.assetId], ['1-past', A])
    const listed = await resolve({ rawMac: 'a4:00:00:00:00:0b' })
    assert.deepEqual([listed.rule, listed.assetId], ['1-listed', D])
    // rule 3: a host key on this network (alpha has a current address there)
    const r3 = await resolve({ hostKey: 'ALPHA-KEY', ip: '10.0.0.50' })
    assert.deepEqual([r3.rule, r3.assetId, r3.hostKey], [3, A, 'alpha-key'])
    // rule 4: the address, no MAC; with a different usable MAC on the same address: rule 5 ends it; nothing known: a new device
    const r4 = await resolve({ ip: '10.0.0.5' })
    assert.deepEqual([r4.rule, r4.assetId], [4, E])
    assert.equal(r4.currentAddress!.ipAddress, '10.0.0.5')
    const r5 = await resolve({ ip: '10.0.0.2', rawMac: 'a4:00:00:00:00:77' })
    assert.deepEqual([r5.rule, r5.assetId, r5.endAddressId], [5, null, aB.addressId])
    assert.equal((await resolve({ ip: '10.0.0.200' })).rule, 6)
    // a typed-in IP (manual, no network) finds the one scanned device at it
    const manual = await resolve({ ip: '10.0.0.5', isManualSource: true, networkKey: undefined })
    assert.deepEqual([manual.rule, manual.assetId, manual.networkKey], [4, E, null])
    // another tenant sees none of it
    assert.equal((await resolve({ tenantId: await seedTenant(d), ip: '10.0.0.5' })).rule, 6)
  } finally { t.close() }
})

test('a router whose global MAC shows on another network is a possible duplicate, not a merge', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const router = await seedAsset(t.db, { tenantId: tenant, hostname: 'router', deviceType: 'network' })
    await t.db.insert(assetAddresses).values({ assetId: router, tenantId: tenant, networkKey: '192.168.0.0/24', ipAddress: '192.168.0.1', macAddress: 'a4:00:00:00:00:21' })
    const r = await resolveAssetIdentity(t.db, { tenantId: tenant, ip: '10.1.1.1', rawMac: 'a4:00:00:00:00:21', hostKey: null, isManualSource: false })
    assert.deepEqual([r.rule, r.assetId, r.possibleDuplicateOf], ['1-possible-duplicate', null, router])
  } finally { t.close() }
})

test('prefetchIdentity: the batch candidates, with booleans and JSON as the planner expects them', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const agentBox = await seedAsset(d, {
      tenantId: tenant, hostname: 'WebHost', hostKey: 'host-key-1', deviceType: 'server', deviceTypeSource: 'agent', source: 'agent', owner: 'ops',
      inventoryCollectedAt: ago(1), personalData: 'sensitive', internetFacingOverride: true, baselineState: { hostname: 'WebHost' },
      endpointInventory: {
        os: { role: 'server' }, software_roles: ['web'],
        network: { listening: [{ port: 80 }], interfaces: [{ ipv4: ['10.0.0.5', '10.0.0.6'] }, { ipv4: 'none' }, { name: 'lo' }, { ipv4: ['10.0.0.7'] }] },
      },
    })
    const plain = await seedAsset(d, { tenantId: tenant, hostname: 'plain', createdAt: ago(3) })
    const listedOnly = await seedAsset(d, { tenantId: tenant, hostname: 'listed' })
    const other = await seedAsset(d, { tenantId: await seedTenant(d), hostname: 'foreign' })
    const addr = (assetId: string, tenantId: string, ip: string, mac: string | null, over: Partial<typeof assetAddresses.$inferInsert> = {}) =>
      d.insert(assetAddresses).values({ assetId, tenantId, networkKey: NET, ipAddress: ip, macAddress: mac, ...over })
    await addr(agentBox, tenant, '10.0.0.5', 'a4:00:00:00:00:01', { lastSeen: ago(1) })
    await addr(plain, tenant, '10.0.0.8', 'a4:00:00:00:00:02', { lastSeen: ago(2) })
    await addr(other, other ? (await d.select().from(assets).where(eq(assets.assetId, other)))[0]!.tenantId! : tenant, '10.0.0.5', 'a4:00:00:00:00:01')
    for (let i = 0; i < 5; i++) await addr(plain, tenant, `10.0.1.${i}`, 'a4:00:00:00:00:03', { endedAt: ago(10 + i), lastSeen: ago(10 + i) })   // five ended: the three newest per MAC
    await d.insert(assetIdentifiers).values([
      { assetId: plain, tenantId: tenant, kind: 'mac', value: 'a4:00:00:00:00:30', source: 'agent' },
      { assetId: listedOnly, tenantId: tenant, kind: 'mac', value: 'a4:00:00:00:00:31', source: 'integration' },
    ])

    const p = await prefetchIdentity(d, tenant, ['a4:00:00:00:00:01', 'a4:00:00:00:00:03', 'a4:00:00:00:00:30', 'a4:00:00:00:00:31'], ['10.0.0.8'], ['host-key-1'], ['webhost'])
    const box = p.assets.find((a) => a.assetId === agentBox)!
    assert.equal(box.agentManaged, true)
    assert.equal(typeof box.agentManaged, 'boolean')
    assert.equal(box.agentRole, 'server')
    assert.deepEqual(box.scoringInventory, { software_roles: ['web'], network: { listening: [{ port: 80 }] } })
    assert.deepEqual(box.agentIps, ['10.0.0.5', '10.0.0.6', '10.0.0.7'])
    assert.equal(box.internetFacingOverride, true)
    assert.equal(box.hasBaseline, true)
    assert.deepEqual(box.baseline, { hostname: 'WebHost' })
    assert.equal(box.personalData, 'sensitive')
    assert.equal(box.hostKey, 'host-key-1')
    const pl = p.assets.find((a) => a.assetId === plain)!
    assert.deepEqual([pl.agentManaged, pl.agentRole, pl.scoringInventory, pl.agentIps, pl.internetFacingOverride, pl.hasBaseline], [false, null, null, [], null, false])
    // this tenant's rows only: the foreign asset holding the same MAC is not a candidate
    assert.equal(p.assets.some((a) => a.assetId === other), false)
    assert.equal(p.addresses.filter((a) => a.macAddress === 'a4:00:00:00:00:01').length, 1)
    const row = p.addresses.find((a) => a.assetId === agentBox)!
    assert.equal(typeof row.lastSeen, 'number')
    assert.equal(typeof row.assetCreatedAt, 'number')
    assert.deepEqual(p.agentMacs, [{ mac: 'a4:00:00:00:00:30', assetId: plain }])
    assert.deepEqual(p.listedMacs, [{ mac: 'a4:00:00:00:00:31', assetId: listedOnly }])
    assert.ok(p.assets.some((a) => a.assetId === listedOnly), 'an asset a tool listed has no address: its state is still loaded')
    assert.deepEqual(p.pastMacAddresses!.map((a) => a.ipAddress), ['10.0.1.0', '10.0.1.1', '10.0.1.2'], 'the three most recent ended addresses of the MAC')
    // nothing asked, nothing read
    t.stats.statements = 0
    const none = await prefetchIdentity(d, tenant, [], [], [])
    assert.deepEqual([none.addresses, none.assets, t.stats.statements], [[], [], 0])
  } finally { t.close() }
})

test('prefetchIdentity takes lists over 100 in one parameter each', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const macs: string[] = [], ips: string[] = [], keys: string[] = [], names: string[] = []
    for (let i = 0; i < 150; i++) {
      macs.push(`a4:00:00:00:${(i >> 8).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}`)
      ips.push(`10.5.0.${i}`); keys.push(`key-${i}`); names.push(`host-${i}`)
    }
    const id = await seedAsset(d, { tenantId: tenant, hostname: 'Host-149', hostKey: 'key-149' })
    await d.insert(assetAddresses).values({ assetId: id, tenantId: tenant, networkKey: NET, ipAddress: '10.5.0.149', macAddress: macs[149] })
    await d.insert(assetIdentifiers).values({ assetId: id, tenantId: tenant, kind: 'mac', value: macs[148]!, source: 'agent' })
    const p = await prefetchIdentity(d, tenant, macs, ips, keys, names)
    assert.equal(p.assets.length, 1)
    assert.equal(p.addresses.length, 1)
    assert.deepEqual(p.agentMacs, [{ mac: macs[148], assetId: id }])
  } finally { t.close() }
})

async function world() {
  const t = testDb()
  const env = testEnv(t, { REPORTS_BUCKET: { delete: async () => {} } as never })
  const tenantId = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  // the relationship rebuild a write queues in the background finds its lock held and stays out (services/relationshipRefresh.ts)
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const send = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/assets${path}`, { headers, body })
  return { t, env, tenantId, userId, headers, send }
}

test('POST /assets with an address or a MAC adopts the device it already is, and ends a reused address', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    const d = w.t.db
    // a new device from an address and a MAC
    const created = await w.send('POST', '', { hostname: 'printer', ip_address: '10.20.0.5', mac_address: 'A4-BB-CC-DD-EE-01' })
    assert.equal(created.status, 201)
    const body = await json(created)
    assert.equal(body.macAddress, 'a4:bb:cc:dd:ee:01')
    assert.equal(body.ipAddress, '10.20.0.5')
    const addrs = await d.select().from(assetAddresses).where(eq(assetAddresses.assetId, body.assetId))
    assert.deepEqual(addrs.map((a) => [a.ipAddress, a.macAddress, a.networkKey, a.endedAt]), [['10.20.0.5', 'a4:bb:cc:dd:ee:01', null, null]])
    assert.equal((await d.select().from(assetSources).where(eq(assetSources.assetId, body.assetId)))[0]!.sourceKind, 'manual')
    // the same MAC at a new address is the same device (rule 1): its address moves
    const moved = await w.send('POST', '', { ip_address: '10.20.0.6', mac_address: 'a4:bb:cc:dd:ee:01' })
    assert.equal(moved.status, 200)
    assert.equal((await json(moved)).assetId, body.assetId)
    assert.deepEqual((await d.select().from(assetAddresses).where(eq(assetAddresses.assetId, body.assetId))).map((a) => a.ipAddress), ['10.20.0.6'])
    // the same address again, no MAC: the same device (rule 4)
    assert.equal((await json(await w.send('POST', '', { ip_address: '10.20.0.6' }))).assetId, body.assetId)
    // a different MAC at that address: another device, and the old address is ended (rule 5)
    const other = await w.send('POST', '', { hostname: 'laptop', ip_address: '10.20.0.6', mac_address: 'a4:bb:cc:dd:ee:02' })
    assert.equal(other.status, 201)
    const otherBody = await json(other)
    assert.notEqual(otherBody.assetId, body.assetId)
    const all = await d.select().from(assetAddresses)
    assert.equal(all.filter((a) => a.endedAt === null).length, 1)
    assert.equal(all.find((a) => a.assetId === body.assetId)!.endedAt instanceof Date, true)
    assert.equal((await d.select().from(assets).where(eq(assets.tenantId, w.tenantId))).length, 2)
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); w.t.close() }
})

function csv(n: number, mac = true): FormData {
  const lines = ['ip_address,hostname,mac_address,owner,device_type']
  for (let i = 0; i < n; i++) lines.push(`10.30.${Math.floor(i / 250)}.${(i % 250) + 1},host-${i},${mac ? `a4:00:00:${(i >> 8).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}:01` : ''},owner ${i},server`)
  const f = new FormData()
  f.set('file', new File([lines.join('\n')], 'assets.csv'))
  return f
}

async function importCsv(w: Awaited<ReturnType<typeof world>>, body: FormData): Promise<Response> {
  const app = (await import('../index')).default
  const req = new Request('http://localhost/api/v1/assets/import', { method: 'POST', headers: w.headers, body })
  const ctx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext
  return app.fetch!(req as never, w.env, ctx) as unknown as Promise<Response>
}

test('spreadsheet import of 300 rows stays under 100 parameters per statement and under 1000 statements', async () => {
  const w = await world()
  const errors = catchErrors()
  try {
    w.t.stats.statements = 0
    const res = await importCsv(w, csv(300))
    assert.equal(res.status, 200)
    assert.deepEqual(await json(res), { imported: 300, updated: 0, errors: [] })
    assert.ok(w.t.stats.statements < 1000, `${w.t.stats.statements} statements`)
    assert.equal((await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))).length, 300)
    assert.equal((await w.t.db.select().from(assetAddresses)).length, 300)
    assert.equal((await w.t.db.select().from(assetSources).where(eq(assetSources.sourceKind, 'spreadsheet'))).length, 300, '"Seen by": listed in the spreadsheet')
    // importing it again matches every row by its MAC: nothing new
    w.t.stats.statements = 0
    const again = await json(await importCsv(w, csv(300)))
    assert.deepEqual([again.imported, again.updated, again.errors], [0, 300, []])
    assert.ok(w.t.stats.statements < 1000, `${w.t.stats.statements} statements on the second import`)
    assert.equal((await w.t.db.select().from(assets).where(eq(assets.tenantId, w.tenantId))).length, 300)
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); w.t.close() }
})
