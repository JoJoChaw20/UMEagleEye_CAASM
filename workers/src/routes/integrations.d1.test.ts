// routes/integrations.ts on D1. Expected values come from the Postgres code of 3583cf4 (`count(*) filter (...)::int`, desc(changed_at),
// `settings || ::jsonb`). Secrets here are fakes; nothing may carry them into a response, an audit row or the console.
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { auditLogs, integrations, sourceRecords } from '../db/schema.d1'
import { openSecret } from '../lib/secretBox'

const logged: string[] = []
const sink = (...a: unknown[]) => { logged.push(a.map((x) => (x instanceof Error ? x.message : typeof x === 'string' ? x : JSON.stringify(x))).join(' ')) }
before(() => { mock.method(console, 'log', sink); mock.method(console, 'warn', sink); mock.method(console, 'error', sink) })
after(() => { mock.restoreAll() })

const json = async (r: Response) => (await r.json()) as Record<string, any>
const TOKEN = 'snipe-FAKE-token-0123456789'
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const KEY = Buffer.alloc(32, 9).toString('base64')

async function world(over: Record<string, unknown> = {}) {
  const t = testDb()
  const env = testEnv(t, { INTEGRATION_KEY: KEY, ...over })
  const tenantId = await seedTenant(t.db)
  await env.KV_CACHE.put(`relationships:rebuilding:${tenantId}`, '1')
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const h = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const call = (method: string, path: string, body?: unknown) => callApi(env, method, `/api/v1/integrations${path}`, { headers: h, body })
  return { t, env, tenantId, userId, h, call }
}
const SNIPE = { kind: 'snipeit', name: 'Snipe', settings: { url: 'https://snipe.example.com' }, secret: TOKEN }
const AZURE = { kind: 'azure', name: 'Azure', settings: { directory_id: '11111111-1111-4111-8111-111111111111', client_id: '22222222-2222-4222-8222-222222222222', subscription_id: '33333333-3333-4333-8333-333333333333' } }

test('integration list never contains secret or settings values', async () => {
  const w = await world({ OIDC_ISSUER: 'https://api.example.com/oidc', OIDC_SIGNING_KEY: 'fake-key-not-a-jwk' })
  try {
    const made = await w.call('POST', '', SNIPE)
    assert.equal(made.status, 201)
    const created = await json(made)
    await w.call('POST', '', AZURE)
    const list = await json(await w.call('GET', ''))
    const text = JSON.stringify(list)
    assert.ok(!text.includes(TOKEN), 'the token is write-only')
    const [stored] = await w.t.db.select().from(integrations).where(eq(integrations.integrationId, created.integration_id))
    assert.ok(stored!.secret && stored!.secret.startsWith('v1.'), 'stored sealed')
    assert.ok(!text.includes(stored!.secret!), 'the sealed value is not sent either')
    assert.equal(await openSecret(stored!.secret!, KEY), TOKEN)
    assert.ok(!JSON.stringify(created).includes(TOKEN) && !JSON.stringify(created).includes(stored!.secret!))
    for (const i of list.integrations) {
      assert.ok(!('secret' in i), 'no secret key')
      assert.deepEqual(Object.keys(i).sort(), ['category', 'create_assets', 'created_at', 'enabled', 'has_secret', 'integration_id', 'kind', 'last_counts', 'last_error',
        'last_sync_at', 'last_sync_ok', 'name', 'secret_hint', 'settings', 'updated_at'])
    }
    // what is sent back: the settings object (connection facts, not credentials), a boolean for the secret and its last 4 characters
    const snipe = list.integrations.find((i: any) => i.kind === 'snipeit')
    assert.deepEqual([snipe.has_secret, snipe.secret_hint, snipe.settings, snipe.category], [true, TOKEN.slice(-4), { url: 'https://snipe.example.com' }, 'register'])
    assert.deepEqual([snipe.enabled, snipe.create_assets, snipe.last_sync_ok, snipe.last_sync_at, snipe.last_error, snipe.last_counts], [true, true, null, null, null, null])
    assert.match(snipe.created_at, ISO)
    assert.match(snipe.updated_at, ISO)
    const azure = list.integrations.find((i: any) => i.kind === 'azure')
    assert.deepEqual([azure.has_secret, azure.secret_hint, azure.category], [false, null, 'cloud'])
    assert.deepEqual(azure.settings, AZURE.settings)
    assert.deepEqual(list.azure_trust, { issuer: 'https://api.example.com/oidc', subject: list.azure_trust.subject, audience: list.azure_trust.audience })
    assert.deepEqual(Object.keys(list.aws_trust).sort(), ['audience', 'issuer', 'provider_host', 'subject'])
    assert.equal(list.aws_trust.provider_host, 'api.example.com/oidc')
    assert.ok(!text.includes('fake-key-not-a-jwk'), 'the signing key is not sent')
    // oldest first
    assert.deepEqual(list.integrations.map((i: any) => i.kind), ['snipeit', 'azure'])
    // no trust info when the issuer is off
    const w2 = await world()
    assert.deepEqual([(await json(await w2.call('GET', ''))).azure_trust, (await json(await w2.call('GET', ''))).aws_trust], [null, null])
    w2.t.close()
    assert.ok(!logged.join('\n').includes(TOKEN))
  } finally { w.t.close() }
})

test('integration list is ordered by creation time and scoped to the tenant; kinds lists the connectors', async () => {
  const w = await world()
  try {
    const other = await seedTenant(w.t.db)
    const at = (m: number) => new Date(Date.now() - m * 60_000)
    await w.t.db.insert(integrations).values([
      { tenantId: w.tenantId, kind: 'spreadsheet', name: 'newest', createdAt: at(1) }, { tenantId: w.tenantId, kind: 'spreadsheet', name: 'oldest', createdAt: at(30) },
      { tenantId: w.tenantId, kind: 'spreadsheet', name: 'middle', createdAt: at(10) }, { tenantId: other, kind: 'spreadsheet', name: 'foreign' },
    ])
    assert.deepEqual((await json(await w.call('GET', ''))).integrations.map((i: any) => i.name), ['oldest', 'middle', 'newest'])
    const kinds = (await json(await w.call('GET', '/kinds'))).kinds
    assert.deepEqual(kinds.map((k: any) => k.kind).sort(), ['aws', 'azure', 'custom', 'snipeit', 'spreadsheet'])
    assert.deepEqual(Object.keys(kinds[0]).sort(), ['category', 'has_secret', 'kind', 'label'])
    // a user who is not a tenant superadmin is refused
    const uid = await seedUser(w.t.db, { tenantId: w.tenantId, role: 'tenant_user', username: 'plain' } as never)
    const ph = await authHeaders(w.env, { userId: uid, role: 'tenant_user', tenantId: w.tenantId, username: 'plain' })
    assert.equal((await callApi(w.env, 'GET', '/api/v1/integrations', { headers: ph })).status, 403)
  } finally { w.t.close() }
})

test('create, edit, remove: validation, the secret kept sealed, audit rows without credentials, records leave with the connection', async () => {
  const w = await world({ OIDC_ISSUER: 'https://api.example.com/oidc', OIDC_SIGNING_KEY: 'x' })
  try {
    assert.equal((await w.call('POST', '', { ...SNIPE, secret: undefined })).status, 400, 'Snipe-IT needs a token')
    assert.equal((await w.call('POST', '', { ...SNIPE, settings: { url: 'http://insecure.example.com' } })).status, 400)
    assert.equal((await w.call('POST', '', { ...SNIPE, name: '' })).status, 400)
    assert.equal((await w.call('POST', '', { ...AZURE, settings: { directory_id: 'nope' } })).status, 400)
    const noOidc = await world()
    assert.equal((await noOidc.call('POST', '', AZURE)).status, 400)
    noOidc.t.close()

    const created = await json(await w.call('POST', '', { ...SNIPE, create_assets: false }))
    assert.equal(created.create_assets, false)
    const id = created.integration_id as string
    // edit: name, enabled, settings, a new token
    const NEW = 'snipe-FAKE-rotated-9876543210'
    const patched = await json(await w.call('PATCH', `/${id}`, { name: 'Snipe 2', enabled: false, create_assets: true, settings: { url: 'https://snipe2.example.com/' }, secret: NEW }))
    assert.deepEqual([patched.name, patched.enabled, patched.create_assets, patched.settings, patched.has_secret, patched.secret_hint],
      ['Snipe 2', false, true, { url: 'https://snipe2.example.com' }, true, NEW.slice(-4)])
    assert.ok(!JSON.stringify(patched).includes(NEW))
    const [row] = await w.t.db.select().from(integrations).where(eq(integrations.integrationId, id))
    assert.equal(await openSecret(row!.secret!, KEY), NEW)
    assert.equal((await w.call('PATCH', `/${id}`, { settings: { url: 'http://x' } })).status, 400)
    assert.equal((await w.call('PATCH', `/${crypto.randomUUID()}`, { name: 'x' })).status, 404)
    assert.equal((await w.call('PATCH', '/not-a-uuid', { name: 'x' })).status, 400)
    // a spreadsheet's settings are not edited here
    const sheet = (await w.t.db.insert(integrations).values({ tenantId: w.tenantId, kind: 'spreadsheet', name: 'S', settings: { file_name: 'a.csv' } }).returning())[0]!
    const ps = await json(await w.call('PATCH', `/${sheet.integrationId}`, { settings: { url: 'https://x.example.com' }, name: 'S2' }))
    assert.deepEqual([ps.name, ps.settings], ['S2', { file_name: 'a.csv' }])

    // audit rows: no credentials
    const audits = await w.t.db.select().from(auditLogs).where(eq(auditLogs.targetEntity, id))
    assert.deepEqual(audits.map((a) => a.actionType).sort(), ['integration.create', 'integration.update'])
    const dump = JSON.stringify(audits)
    assert.ok(!dump.includes(TOKEN) && !dump.includes(NEW) && !dump.includes('v1.'))
    assert.equal((audits.find((a) => a.actionType === 'integration.update')!.newState as any).secret_changed, true)

    // remove: its records go with it, assets stay
    const asset = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'keep' })
    await w.t.db.insert(sourceRecords).values({ integrationId: id, tenantId: w.tenantId, externalId: 'e1', data: { external_id: 'e1' } as never, hash: 'h', assetId: asset })
    assert.equal((await w.call('DELETE', `/${crypto.randomUUID()}`)).status, 404)
    assert.deepEqual(await json(await w.call('DELETE', `/${id}`)), { detail: 'Integration removed' })
    assert.equal((await w.t.db.select().from(sourceRecords)).length, 0)
    assert.equal((await w.t.db.select().from(integrations).where(eq(integrations.integrationId, id))).length, 0)
    assert.equal((await w.call('GET', `/${id}/records`)).status, 404)
    assert.ok(!(JSON.stringify(await w.t.db.select().from(auditLogs))).includes(TOKEN))
    // another tenant cannot touch it
    const other = await seedTenant(w.t.db)
    const uid = await seedUser(w.t.db, { tenantId: other, role: 'tenant_superadmin', username: 'o2' })
    const oh = await authHeaders(w.env, { userId: uid, role: 'tenant_superadmin', tenantId: other, username: 'o2' })
    assert.equal((await callApi(w.env, 'PATCH', `/api/v1/integrations/${sheet.integrationId}`, { headers: oh, body: { name: 'x' } })).status, 404)
    assert.equal((await callApi(w.env, 'DELETE', `/api/v1/integrations/${sheet.integrationId}`, { headers: oh })).status, 404)
    assert.ok(!logged.join('\n').includes(NEW))
  } finally { w.t.close() }
})

test('records list: states, counts, newest change first, 200 per page, typed JSON', async () => {
  const w = await world()
  try {
    const sheet = (await w.t.db.insert(integrations).values({ tenantId: w.tenantId, kind: 'spreadsheet', name: 'S' }).returning())[0]!
    const id = sheet.integrationId
    const seen = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'seen-pc', ipAddress: '10.0.0.7', lastScanned: new Date() })
    const listed = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'listed-pc' })
    // 205 records; changed_at descending by index
    w.t.raw.prepare(`INSERT INTO source_records (integration_id, tenant_id, external_id, data, hash, changed_at)
      WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 205)
      SELECT ?, ?, 'e' || i, '{"external_id":"e' || i || '","name":"n' || i || '"}', 'h' || i, strftime('%Y-%m-%dT%H:%M:%fZ', '2026-12-01', '+' || i || ' minutes') FROM n`).run(id, w.tenantId)
    w.t.raw.prepare(`UPDATE source_records SET asset_id = ?, matched_by = 'serial' WHERE external_id IN ('e0', 'e1')`).run(seen)
    w.t.raw.prepare(`UPDATE source_records SET asset_id = ?, matched_by = 'created' WHERE external_id = 'e2'`).run(listed)
    w.t.raw.prepare(`UPDATE source_records SET removed_at = '2026-12-10T00:00:00.000Z' WHERE external_id IN ('e3', 'e4', 'e5')`).run()
    w.t.raw.prepare(`UPDATE source_records SET removed_at = '2026-12-10T00:00:00.000Z', asset_id = ? WHERE external_id = 'e6'`).run(seen)
    const other = (await w.t.db.insert(integrations).values({ tenantId: w.tenantId, kind: 'spreadsheet', name: 'Other' }).returning())[0]!
    await w.t.db.insert(sourceRecords).values({ integrationId: other.integrationId, tenantId: w.tenantId, externalId: 'x', data: {} as never, hash: 'x' })

    const page1 = await json(await w.call('GET', `/${id}/records?page_size=200`))
    assert.equal(page1.total, 205)
    assert.deepEqual([page1.page, page1.page_size, page1.records.length], [1, 200, 200])
    assert.equal(page1.records[0].external_id, 'e204', 'newest change first')
    assert.equal(page1.records[199].external_id, 'e5')
    // matched = tied to a device that was seen and not removed; listed only = the rest not removed; removed = removed_at
    assert.deepEqual(page1.states, { matched: 2, unmatched: 205 - 2 - 4, removed: 4 })
    assert.ok(Object.values(page1.states).every((v) => typeof v === 'number'))
    assert.equal(typeof page1.total, 'number')
    const m = await json(await w.call('GET', `/${id}/records?state=matched`))
    const first = m.records.find((r: any) => r.external_id === 'e1')
    assert.deepEqual(Object.keys(first).sort(), ['asset_hostname', 'asset_id', 'asset_ip', 'changed_at', 'data', 'external_id', 'first_seen', 'matched_by', 'record_id', 'removed_at'])
    assert.deepEqual([first.data, first.asset_hostname, first.asset_ip, first.matched_by, first.removed_at], [{ external_id: 'e1', name: 'n1' }, 'seen-pc', '10.0.0.7', 'serial', null])
    assert.match(first.changed_at, ISO)
    assert.match(first.first_seen, ISO)
    const unlinked = page1.records.find((r: any) => r.external_id === 'e10')
    assert.deepEqual([unlinked.asset_id, unlinked.asset_hostname, unlinked.asset_ip, unlinked.matched_by], [null, null, null, null])
    assert.equal((await json(await w.call('GET', `/${id}/records?page_size=200&page=2`))).records.length, 5)
    assert.deepEqual([m.total, m.records.map((r: any) => r.external_id).sort()], [2, ['e0', 'e1']])
    const u = await json(await w.call('GET', `/${id}/records?state=unmatched&page_size=1`))
    assert.equal(u.total, 199)
    assert.equal(u.records.length, 1)
    assert.equal(u.records[0].external_id, 'e204')
    const r = await json(await w.call('GET', `/${id}/records?state=removed`))
    assert.deepEqual([r.total, r.records.map((x: any) => x.external_id).sort()], [4, ['e3', 'e4', 'e5', 'e6']])
    assert.equal((await w.call('GET', `/${id}/records?state=bogus`)).status, 400)
    assert.equal((await w.call('GET', `/${id}/records?page_size=201`)).status, 400)
  } finally { w.t.close() }
})

test('test and sync: a Snipe-IT connection is read through its token (never echoed), synced at most once a minute, with the summary audited', async () => {
  const w = await world()
  const requests: { url: string; auth: string | null }[] = []
  const fetchMock = mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    requests.push({ url: String(url), auth: new Headers(init.headers).get('Authorization') })
    const archived = String(url).includes('status=Archived')
    return new Response(JSON.stringify({ total: archived ? 0 : 7, rows: archived ? [] : Array.from({ length: 7 }, (_, i) => (
      { id: i + 1, name: `Laptop ${i}`, serial: `SNIPE${i}`, asset_tag: `A${i}`, status_label: { name: 'Deployed', status_meta: 'deployed' } })) }))
  })
  try {
    const created = await json(await w.call('POST', '', SNIPE))
    const id = created.integration_id as string
    const tested = await json(await w.call('POST', `/${id}/test`))
    assert.equal(tested.ok, true)
    assert.equal(tested.count, 7)
    assert.equal(tested.sample.length, 5)
    assert.deepEqual(Object.keys(tested.sample[0]).sort(), ['asset_tag', 'name', 'serial', 'status'])
    assert.equal((await w.t.db.select().from(sourceRecords)).length, 0, 'a test writes nothing')
    assert.ok(requests.every((r) => r.auth === `Bearer ${TOKEN}`))
    assert.ok(!JSON.stringify(tested).includes(TOKEN))

    const synced = await w.call('POST', `/${id}/sync`)
    assert.equal(synced.status, 200)
    const summary = await json(synced)
    assert.deepEqual([summary.ok, summary.records, summary.added, summary.assets_created, summary.matched, summary.purged], [true, 7, 7, 7, 0, 0])
    assert.deepEqual(summary.alerts, { opened: 0, updated: 0, resolved: 0, suppressed: 0 })
    assert.equal((await w.call('POST', `/${id}/sync`)).status, 429)
    const [row] = await w.t.db.select().from(integrations).where(eq(integrations.integrationId, id))
    assert.deepEqual([row!.lastSyncOk, (row!.lastCounts as any).records], [true, 7])
    const audits = await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'integration.sync'))
    assert.equal(audits.length, 1)
    assert.ok(!JSON.stringify(audits).includes(TOKEN))
    // the list now carries last-sync facts with their types
    const item = (await json(await w.call('GET', ''))).integrations[0]
    assert.deepEqual([item.last_sync_ok, typeof item.last_counts, item.last_counts.assets_created, item.last_error], [true, 'object', 7, null])
    assert.match(item.last_sync_at, ISO)
    // the records page after a sync: seven listed-only devices
    const recs = await json(await w.call('GET', `/${id}/records`))
    assert.deepEqual(recs.states, { matched: 0, unmatched: 7, removed: 0 })
    // a token the tool refuses: the test and the sync say why, without the token
    fetchMock.mock.restore()
    const refused = mock.method(globalThis, 'fetch', async () => new Response('no', { status: 401 }))
    const bad = await json(await w.call('POST', `/${id}/test`))
    assert.deepEqual(bad, { ok: false, error: 'Snipe-IT refused the API token (check it and its permissions)' })
    refused.mock.restore()
    assert.equal((await w.call('POST', `/${crypto.randomUUID()}/test`)).status, 404)
    assert.equal((await w.call('POST', `/${crypto.randomUUID()}/sync`)).status, 404)
    assert.ok(!logged.join('\n').includes(TOKEN))
  } finally { try { fetchMock.mock.restore() } catch { /* already restored */ } w.t.close() }
})
