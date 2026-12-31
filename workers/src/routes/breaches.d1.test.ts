// routes/breaches.ts on D1. Postgres original (364f9c0): desc() on aware_at, .returning(), json harm_criteria, Date columns.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { breachRegister } from '../db/schema.d1'

const DAY = 86_400_000
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as any

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const admin = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId: admin, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const asset = await seedAsset(t.db, { tenantId, hostname: 'db-01', ipAddress: '10.0.0.9', personalData: 'sensitive' } as never)
  const otherAsset = await seedAsset(t.db, { tenantId: other, hostname: 'x' })
  const event = await seedEvent(t.db, { assetId: asset, eventType: 'exposure', severity: 'high', firstSeen: new Date('2026-11-10T08:30:00Z') } as never)
  const call = (method: string, path: string, body?: unknown, h = headers) => callApi(env, method, `/api/v1/breaches${path}`, { headers: h, body })
  return { t, env, tenantId, other, admin, headers, saHeaders, asset, otherAsset, event, call }
}

test('breach register: create, list newest first with the asset and alert, update, export and delete after retention', async () => {
  const w = await world()
  try {
    const mk = (title: string, awareAt: string, extra: Record<string, unknown> = {}) => w.call('POST', '', { title, aware_at: awareAt, ...extra })
    const r1 = await mk('Older breach', '2026-11-01T09:00:00Z')
    assert.equal(r1.status, 201)
    const created = await json(r1)
    assert.deepEqual([created.title, created.sensitive, created.harm_criteria, created.event_id, created.asset_hostname], ['Older breach', false, [], null, null])
    assert.match(created.aware_at, ISO)
    assert.match(created.created_at, ISO)
    assert.equal(typeof created.may_delete, 'boolean')
    const r2 = await mk('Newer breach', '2026-12-01T09:00', { event_id: w.event, asset_id: w.asset, sensitive: true, harm_criteria: ['scale', 'sensitive'], people_affected: 1200, system_involved: null, chronology: 'a,"b"' })
    assert.equal(r2.status, 201)
    const newer = await json(r2)
    assert.deepEqual([newer.sensitive, newer.harm_criteria, newer.people_affected], [true, ['scale', 'sensitive'], 1200])
    assert.equal((await mk('Foreign', '2026-12-01T09:00:00Z', { asset_id: w.otherAsset })).status, 400, 'an asset of another tenant')

    const list = await json(await w.call('GET', ''))
    assert.deepEqual(list.items.map((i: any) => i.title), ['Newer breach', 'Older breach'])
    assert.deepEqual([list.items[0].asset_hostname, list.items[0].event_type], ['db-01', 'exposure'])
    assert.equal(list.criteria.length, 5)
    assert.equal((await json(await w.call('GET', '', undefined, w.saHeaders))).items.length, 2, 'the superadmin sees all')

    const csv = await w.call('GET', '/export.csv')
    assert.equal(csv.status, 200)
    const bytes = new Uint8Array(await csv.clone().arrayBuffer())
    assert.deepEqual([...bytes.slice(0, 3)], [0xef, 0xbb, 0xbf], 'a byte order mark for Excel')
    const text = await csv.text()
    assert.ok(text.startsWith('Title,'))
    assert.ok(text.includes('"a,""b"""'))
    assert.equal(text.trim().split('\r\n').length, 3)

    const pre = await json(await w.call('GET', `/prefill?event_id=${w.event}`))
    assert.deepEqual([pre.title, pre.sensitive, pre.system_involved], ['Possible personal data breach on db-01', true, 'db-01'])
    assert.equal(pre.chronology.startsWith('2026-11-10 08:30 UTC: UMEagleEye alert (exposure) on db-01'), true)
    assert.match(pre.aware_at, ISO)

    const up = await w.call('PATCH', `/${newer.breach_id}`, { title: 'Newer breach v2', aware_at: '2026-12-01T09:00:00Z', commissioner_notified_at: '2026-12-02T09:00:00Z' })
    assert.equal(up.status, 200)
    const upd = await json(up)
    assert.equal(upd.title, 'Newer breach v2')
    assert.match(upd.commissioner_notified_at, ISO)
    assert.equal((await w.call('PATCH', `/${created.breach_id}`, { title: 'x' })).status, 400)
    assert.equal((await w.call('PATCH', '/not-a-uuid', { title: 'xyz', aware_at: '2026-12-01T09:00:00Z' })).status, 404)

    // retention: not deletable at once, deletable after two years
    const del = await w.call('DELETE', `/${created.breach_id}`)
    assert.equal(del.status, 409)
    await w.t.db.insert(breachRegister).values({ tenantId: w.tenantId, title: 'ancient', awareAt: new Date(Date.now() - 800 * DAY) } as never)
    const ancient = (await json(await w.call('GET', ''))).items.find((i: any) => i.title === 'ancient')
    assert.equal(ancient.may_delete, true)
    assert.equal((await w.call('DELETE', `/${ancient.breach_id}`)).status, 200)
    assert.equal((await json(await w.call('GET', ''))).items.length, 2)
  } finally { w.t.close() }
})

// OWASP CSV injection: typed text that would run as a formula in Excel is made text (lib/csv.ts)
test('breach register export: a title that starts a formula is made text', async () => {
  const w = await world()
  try {
    assert.equal((await w.call('POST', '', { title: '=cmd|"/c calc"!A1', aware_at: '2026-10-01T09:00:00Z' })).status, 201)
    const text = await (await w.call('GET', '/export.csv')).text()
    assert.ok(text.includes('"\'=cmd|""/c calc""!A1"'), text)
  } finally { w.t.close() }
})
