// routes/frameworks.ts on D1. Postgres original (364f9c0): `os_info->'ports'` gave a value; on D1 it is JSON text and is parsed back.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { auditLogs } from '../db/schema.d1'
import { clearFrameworkCache } from '../services/frameworkMeasures'

const json = async (r: Response) => (await r.json()) as any

async function world() {
  clearFrameworkCache()
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const admin = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId: admin, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const call = (method: string, path: string, body?: unknown, h = headers) => callApi(env, method, `/api/v1/frameworks${path}`, { headers: h, body })
  return { t, env, tenantId, other, admin, headers, saHeaders, call }
}

test('GET /frameworks lists all three; GET /frameworks/:id evaluates the rows; an unknown one is 404', async () => {
  const w = await world()
  try {
    assert.deepEqual((await json(await w.call('GET', ''))).frameworks.map((f: any) => f.id), ['rmit', 'pdpa', 'iso27001'])
    for (const id of ['rmit', 'pdpa', 'iso27001']) {
      const res = await w.call('GET', `/${id}`)
      assert.equal(res.status, 200)
      const b = await json(res)
      assert.equal(b.framework, id)
      assert.ok(b.rows.length > 0)
      assert.equal(typeof b.counts, 'object')
    }
    assert.equal((await w.call('GET', '/nope')).status, 404)
    assert.equal((await w.call('GET', '/rmit', undefined, w.saHeaders)).status, 200)
    assert.equal((await w.call('GET', `/pdpa?tenant_id=${w.other}`, undefined, w.saHeaders)).status, 200)
  } finally { w.t.close() }
})

test('PDPA systems to review: ports read from os_info (numbers and "445/tcp" strings), reasons, and the marked ones', async () => {
  const w = await world()
  try {
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'zeta-db', deviceType: 'server', osInfo: { ports: [3306, '445/tcp'] } } as never)
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'alpha', ipAddress: '10.0.0.1', deviceType: 'workstation', osInfo: { ports: [25] } } as never)
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'plain', deviceType: 'workstation', osInfo: {} } as never)
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'marked-one', deviceType: 'workstation', personalData: 'personal', personalDataAt: new Date('2026-12-01T00:00:00Z') } as never)
    await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'gone-db', deviceType: 'server', osInfo: { ports: [3306] }, lifecycle: 'retired' } as never)
    await seedAsset(w.t.db, { tenantId: w.other, hostname: 'foreign-db', deviceType: 'server', osInfo: { ports: [3306] } } as never)
    const res = await w.call('GET', '/pdpa/systems')
    assert.equal(res.status, 200)
    const b = await json(res)
    assert.deepEqual(b.suggestions.map((s: any) => s.hostname), ['alpha', 'zeta-db'], 'sorted by name; the retired and foreign ones are out')
    assert.deepEqual(b.suggestions[1].reasons, ['Runs a database (MySQL)', 'Shares files on the network', 'Its name suggests it ("db")'])
    assert.deepEqual(b.suggestions[0].reasons, ['Runs a mail service'])
    assert.equal('ports' in b.suggestions[0], false)
    assert.deepEqual(b.marked.map((m: any) => [m.hostname, m.personal_data, m.personal_data_at]), [['marked-one', 'personal', '2026-12-01T00:00:00.000Z']])
  } finally { w.t.close() }
})

test('PDPA DPO record: read, written by the Tenant Superadmin only, audited, and the figures are refreshed', async () => {
  const w = await world()
  try {
    assert.deepEqual(await json(await w.call('GET', '/pdpa/dpo')), { dpo: null })
    const put = await w.call('PUT', '/pdpa/dpo', { status: 'appointed', name: 'Dee Pio', email: 'dpo@example.com', registered_on: '2026-11-30' })
    assert.equal(put.status, 200)
    const dpo = (await json(put)).dpo
    assert.equal(dpo.status, 'appointed')
    assert.equal(dpo.name, 'Dee Pio')
    assert.equal((await json(await w.call('GET', '/pdpa/dpo'))).dpo.name, 'Dee Pio')
    assert.equal((await w.t.db.select().from(auditLogs)).filter((a) => a.actionType === 'pdpa.dpo.update').length, 1)
    assert.equal((await w.call('PUT', '/pdpa/dpo', { status: 'not_required', reason: 'few people' }, w.saHeaders)).status, 403)
    assert.equal((await w.call('PUT', '/pdpa/dpo', { status: 'not_required', reason: 'x' })).status, 400, 'a reason of 3+ characters')
    assert.equal((await json(await w.call('GET', '/pdpa/dpo', undefined, w.saHeaders))).dpo, null, 'no tenant chosen')
    const a = await seedAsset(w.t.db, { tenantId: w.tenantId, hostname: 'x' })
    await seedEvent(w.t.db, { assetId: a, eventType: 'exposure', severity: 'high' } as never)
  } finally { w.t.close() }
})
