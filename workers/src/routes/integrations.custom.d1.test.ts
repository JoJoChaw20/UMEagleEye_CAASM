// The custom API connector through routes/integrations.ts on D1: preview → create → sync → records, against a fake
// tool (globalThis.fetch). The key is a fake; nothing may carry it into a response, the settings or an audit row.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { auditLogs, integrations, sourceRecords } from '../db/schema.d1'
import { openSecret } from '../lib/secretBox'
import { sourceCheckSql } from '../services/sourceChecks'
import { assets } from '../db/schema.d1'

const KEY = Buffer.alloc(32, 9).toString('base64')
const SECRET = 'Token custom-FAKE-key-0123456789'
const URL_ = 'https://assets.example.com/api/dcim/devices/'
const json = async (r: Response) => (await r.json()) as Record<string, any>

const DEVICES = [
  { id: 1, name: 'core-sw-01', serial: 'FDO1111', site: { name: 'KL HQ' }, status: { value: 'active', label: 'Active' }, primary_ip4: { address: '10.0.0.1/24' } },
  { id: 2, name: 'edge-fw-01', serial: 'FGT2222', site: { name: 'KL HQ' }, status: { value: 'offline', label: 'Offline' }, primary_ip4: null },
  { id: 3, name: 'old-sw', serial: 'OLD3333', site: { name: 'Store' }, status: { value: 'decommissioning', label: 'Decommissioning' }, primary_ip4: null },
]

async function world() {
  const t = testDb()
  const env = testEnv(t, { INTEGRATION_KEY: KEY })
  const tenantId = await seedTenant(t.db)
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const h = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const call = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/integrations${path}`, { headers: h, body })
  return { t, env, tenantId, call }
}

/** The fake tool: two pages by next link; only the right key is let in. */
function tool() {
  const seen: string[] = []
  const realFetch = globalThis.fetch
  globalThis.fetch = (async (input: string, init?: RequestInit) => {
    const url = String(input)
    seen.push(url)
    if ((init?.headers as Record<string, string>)?.['Authorization'] !== SECRET) return new Response('{"detail":"Invalid token"}', { status: 403 })
    if (url === URL_) return Response.json({ count: 3, next: `${URL_}?offset=2`, results: DEVICES.slice(0, 2) })
    if (url === `${URL_}?offset=2`) return Response.json({ count: 3, next: null, results: DEVICES.slice(2) })
    return new Response('nope', { status: 404 })
  }) as typeof fetch
  return { seen, restore: () => { globalThis.fetch = realFetch } }
}

test('custom API: preview suggests the mapping, create seals the key, sync stores and matches the devices', async () => {
  const w = await world()
  const errors = catchErrors()
  const fake = tool()
  try {
    const conn = { url: URL_, auth: 'header', header_name: 'Authorization' }
    // preview with a wrong key: the tool's refusal, nothing stored
    let p = await json(await w.call('POST', '/preview', { settings: conn, secret: 'Token wrong-key-123' }))
    assert.equal(p.ok, false)
    assert.match(p.error, /refused the sign-in \(403\)/)
    p = await json(await w.call('POST', '/preview', { settings: conn, secret: SECRET }))
    assert.equal(p.ok, true)
    assert.equal(p.records_path, 'results')
    assert.deepEqual(p.suggested.paging, { type: 'next', path: 'next' })
    assert.equal(p.suggested.id_path, 'id')
    assert.deepEqual([p.suggested.mapping.name, p.suggested.mapping.serial, p.suggested.mapping.location, p.suggested.mapping.ip],
      ['name', 'serial', 'site', 'primary_ip4'])        // an object is read by its address
    assert.equal(p.sample[0].name, 'core-sw-01')
    assert.equal(JSON.stringify(p).includes('FAKE'), false)
    assert.equal((await w.t.db.select().from(integrations)).length, 0, 'a preview stores nothing')

    // a device UMEagleEye already knows, by its serial
    const known = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'core-sw-01', serialNumber: 'FDO1111', deviceType: 'network' } as never)

    const create = await w.call('POST', '', { kind: 'custom', name: 'NetBox', secret: SECRET,
      settings: { ...conn, records_path: p.records_path, id_path: p.suggested.id_path, mapping: p.suggested.mapping, paging: p.suggested.paging, category: 'register' } })
    assert.equal(create.status, 201)
    const made = await json(create)
    assert.deepEqual([made.kind, made.category, made.has_secret], ['custom', 'register', true])
    assert.equal(JSON.stringify(made).includes('FAKE'), false)
    const [row] = await w.t.db.select().from(integrations).where(eq(integrations.integrationId, made.integration_id))
    assert.equal(await openSecret(row!.secret!, KEY), SECRET)
    assert.equal(JSON.stringify(row!.settings).includes('FAKE'), false)
    assert.equal((await w.call('POST', '', { kind: 'custom', name: 'No key', settings: row!.settings })).status, 400)

    const sync = await json(await w.call('POST', `/${made.integration_id}/sync`))
    assert.equal(sync.ok, true)
    assert.equal(sync.records, 3)
    assert.equal(fake.seen.filter((u) => u.startsWith(URL_)).length, 2 + 2, 'two preview pages read, then the two pages of the sync')
    const recs = await w.t.db.select().from(sourceRecords).where(eq(sourceRecords.integrationId, made.integration_id))
    assert.equal(recs.length, 3)
    const core = recs.find((r) => r.externalId === '1')!
    assert.equal(core.assetId, known, 'matched by serial')
    assert.deepEqual((core.data as any).ips, ['10.0.0.1'])
    assert.equal((recs.find((r) => r.externalId === '2')!.data as any).status, 'inactive', 'Offline → in stock')

    // a register: a device seen on the network that it does not list is "Not in any register"
    const stray = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'stray-pc', deviceType: 'workstation', lastScanned: new Date() } as never)
    const notIn = await w.t.db.select({ id: assets.assetId }).from(assets).where(sourceCheckSql('not_in_register'))
    assert.ok(notIn.some((a) => a.id === stray))
    // as "other source" it says nothing about absence
    await w.call('PATCH', `/${made.integration_id}`, { settings: { ...row!.settings as object, category: 'source' } })
    assert.equal((await w.t.db.select({ id: assets.assetId }).from(assets).where(sourceCheckSql('not_in_register'))).some((a) => a.id === stray), false)

    // the stored key never goes to another site: a preview or an edit that moves the address must give the key again
    const seenBefore = fake.seen.length
    const away = { ...row!.settings as object, url: 'https://collector.attacker.example/api/' }
    p = await json(await w.call('POST', '/preview', { settings: away, integration_id: made.integration_id }))
    assert.equal(p.ok, false)
    assert.match(p.error, /another site/)
    assert.equal(fake.seen.length, seenBefore, 'nothing fetched')
    const moved = await w.call('PATCH', `/${made.integration_id}`, { settings: away })
    assert.equal(moved.status, 400)
    assert.match((await json(moved)).detail, /another site/)
    const [kept] = await w.t.db.select().from(integrations).where(eq(integrations.integrationId, made.integration_id))
    assert.equal((kept!.settings as any).url, URL_, 'address unchanged')
    assert.equal((await w.call('PATCH', `/${made.integration_id}`, { settings: away, secret: 'Token typed-again-123' })).status, 200,
      'with the key typed again the move is allowed')

    const logs = await w.t.db.select().from(auditLogs)
    assert.ok(logs.some((l) => l.actionType === 'integration.preview'))
    assert.equal(JSON.stringify(logs).includes('FAKE'), false)
    assert.deepEqual(errors.messages, [])
  } finally { fake.restore(); errors.restore(); w.t.close() }
})
