// A suspended organisation (tenants.is_active = false, set by the platform superadmin) is refused everywhere: its
// users cannot sign in or go on with a session, its agents are refused (and keep trying, so they come back when it
// is reactivated), and an install code cannot enrol a new agent. Its data is kept. The platform superadmin is not
// part of any organisation and is never refused. services/tenantStatus.ts, middleware/auth.ts,
// middleware/agentTenantGate.ts, routes/auth.ts, routes/enrolment.ts.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { TEST_PASSWORD, freshCode, seedLogin, seedTenant, seedUser } from '../db/testing/seed'
import { agents, tenants } from '../db/schema.d1'
import { sha256Hex } from '../lib/mfa'
import { TENANT_SUSPENDED } from '../services/tenantStatus'

const KEY = 'agent-key-0123456789'
const json = async (r: Response) => (await r.json()) as Record<string, any>

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const boss = await seedLogin(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const h = await authHeaders(env, { userId: boss.userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saH = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const [agent] = await t.db.insert(agents).values({ tenantId, name: 'pc-01', apiKeyHash: await sha256Hex(KEY) }).returning()
  const agentH = { Authorization: `Bearer ${KEY}`, 'X-Agent-ID': agent!.agentId }
  const setActive = (on: boolean, id = tenantId) => t.db.update(tenants).set({ isActive: on }).where(eq(tenants.tenantId, id))
  const call = (method: string, path: string, opts: { headers?: Record<string, string>; body?: unknown } = {}) =>
    callApi(env, method, `/api/v1${path}`, opts)
  return { t, env, tenantId, other, boss, h, saH, agent: agent!, agentH, setActive, call }
}

test('a suspended organisation\'s user cannot sign in; a wrong password still reads as one', async () => {
  const w = await world()
  try {
    await w.setActive(false)
    const ok = await w.call('POST', '/auth/login', { body: { username: 'boss', password: TEST_PASSWORD } })
    assert.equal(ok.status, 403)
    assert.equal((await json(ok)).detail, TENANT_SUSPENDED)
    const wrong = await w.call('POST', '/auth/login', { body: { username: 'boss', password: 'not-the-password' } })
    assert.deepEqual([wrong.status, (await json(wrong)).detail], [401, 'Invalid credentials'], 'nothing told to a wrong password')
    await w.setActive(true)
    assert.equal((await w.call('POST', '/auth/login', { body: { username: 'boss', password: TEST_PASSWORD } })).status, 200)
  } finally { w.t.close() }
})

test('suspending mid sign-in stops the MFA step', async () => {
  const w = await world()
  try {
    const { mfa_token } = await json(await w.call('POST', '/auth/login', { body: { username: 'boss', password: TEST_PASSWORD } }))
    await w.setActive(false)
    const res = await w.call('POST', '/auth/mfa/verify', { body: { mfa_token, code: await freshCode(w.t.db, w.boss.userId, w.boss.secret) } })
    assert.deepEqual([res.status, (await json(res)).detail], [403, TENANT_SUSPENDED])
  } finally { w.t.close() }
})

test('a session of a suspended organisation ends at its next request; reactivated, a new one works', async () => {
  const w = await world()
  try {
    assert.equal((await w.call('GET', '/assets', { headers: w.h })).status, 200)
    await w.setActive(false)
    for (const path of ['/assets', '/auth/me', '/reports/list']) {
      const res = await w.call('GET', path, { headers: w.h })
      assert.deepEqual([res.status, (await json(res)).detail], [401, TENANT_SUSPENDED], path)
    }
    await w.setActive(true)
    assert.equal((await w.call('GET', '/assets', { headers: w.h })).status, 200)
  } finally { w.t.close() }
})

test('the platform superadmin is never refused, and still sees and reactivates the suspended organisation', async () => {
  const w = await world()
  try {
    await w.setActive(false)
    const list = await json(await w.call('GET', '/tenants', { headers: w.saH }))
    assert.equal(list.tenants.find((t: any) => t.tenant_id === w.tenantId).is_active, false)
    assert.equal((await w.call('PATCH', `/tenants/${w.tenantId}`, { headers: w.saH, body: { is_active: true } })).status, 200)
    assert.equal((await w.call('GET', '/assets', { headers: w.h })).status, 200)
  } finally { w.t.close() }
})

test('a suspended organisation\'s agent is refused on every agent route; a wrong key is still a wrong key', async () => {
  const w = await world()
  try {
    const id = w.agent.agentId
    await w.setActive(false)
    // by X-Agent-ID (the computer agent sends it on every request) and by the path (the phone agent does not)
    const calls: Array<[string, string, Record<string, string>, unknown?]> = [
      ['POST', `/agents/${id}/heartbeat`, { Authorization: `Bearer ${KEY}` }, { version: '1' }],
      ['POST', `/agents/${id}/inventory`, { Authorization: `Bearer ${KEY}` }, {}],
      ['GET', `/agents/${id}/package`, { Authorization: `Bearer ${KEY}` }],
      ['GET', '/scans/pending', w.agentH],
      ['POST', '/scans/agent-reset', w.agentH, {}],
      ['GET', '/sightings/indicators', w.agentH],
      ['POST', '/sboms/agent-start', w.agentH, {}],
      ['POST', '/network/topology', w.agentH, {}],
    ]
    for (const [method, path, headers, body] of calls) {
      const res = await w.call(method, path, { headers, body })
      assert.deepEqual([res.status, (await json(res)).detail], [403, TENANT_SUSPENDED], `${method} ${path}`)
    }
    const wrong = await w.call('POST', `/agents/${id}/heartbeat`, { headers: { Authorization: 'Bearer wrong' }, body: { version: '1' } })
    assert.equal(wrong.status, 401, 'the route\'s own answer: the gate says nothing about another key')
    await w.setActive(true)
    assert.equal((await w.call('POST', `/agents/${id}/heartbeat`, { headers: { Authorization: `Bearer ${KEY}` }, body: { version: '1' } })).status, 200)
  } finally { w.t.close() }
})

test('another organisation\'s agent is not affected by this one\'s suspension', async () => {
  const w = await world()
  try {
    const [theirs] = await w.t.db.insert(agents).values({ tenantId: w.other, name: 'pc-02', apiKeyHash: await sha256Hex(KEY) }).returning()
    await w.setActive(false)
    const res = await w.call('POST', `/agents/${theirs!.agentId}/heartbeat`, { headers: { Authorization: `Bearer ${KEY}` }, body: { version: '1' } })
    assert.equal(res.status, 200)
  } finally { w.t.close() }
})

test('an install code of a suspended organisation enrols no agent', async () => {
  const w = await world()
  try {
    const { token } = await json(await w.call('POST', '/enrolment/tokens', { headers: w.h, body: { name: 'Laptops' } }))
    await w.setActive(false)
    const before = (await w.t.db.select().from(agents)).length
    const res = await w.call('POST', '/enrolment/enrol', { body: { token } })
    assert.deepEqual([res.status, (await json(res)).detail], [403, TENANT_SUSPENDED])
    assert.equal((await w.t.db.select().from(agents)).length, before)
  } finally { w.t.close() }
})
