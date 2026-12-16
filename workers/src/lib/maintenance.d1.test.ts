// The write pause (lib/maintenance.ts): while MAINTENANCE_READONLY is "1" every HTTP write is answered 503 before
// auth and before any handler; reads, HEAD and CORS preflights are untouched.
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedTenant, seedUser, testPasswordHash } from '../db/testing/seed'
import { agents } from '../db/schema.d1'
import { PAUSED_QUEUE_DELAY_SECONDS, isPaused } from './maintenance'
import worker from '../index'

const BODY = { error: 'maintenance', message: 'try again in a minute', detail: 'try again in a minute' }
const KEY = 'agent-key-for-the-test'
const ORIGIN = 'https://umeagleeye.pages.dev'
const sha = async (s: string) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))).map((b) => b.toString(16).padStart(2, '0')).join('')
const BAD_LOGIN = { body: { username: 'nobody', password: 'nope' } }

before(() => { mock.method(console, 'log', () => {}); mock.method(console, 'warn', () => {}) })
after(() => { mock.restoreAll() })

test('isPaused is true only for the literal 1', () => {
  assert.equal(isPaused({ MAINTENANCE_READONLY: '1' }), true)
  for (const v of [undefined, '0', '', 'true', ' 1', '1 ']) assert.equal(isPaused({ MAINTENANCE_READONLY: v }), false)
})

test('off by default: a failed login is 401, not 503', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const res = await callApi(env, 'POST', '/api/v1/auth/login', BAD_LOGIN)
    assert.equal(res.status, 401)
    assert.equal(res.headers.get('retry-after'), null)
  } finally { t.close() }
})

test('a flag value other than 1 is off', async () => {
  for (const v of ['0', '', 'true', ' 1']) {
    const t = testDb()
    try {
      const env = testEnv(t, { MAINTENANCE_READONLY: v })
      assert.equal((await callApi(env, 'POST', '/api/v1/auth/login', BAD_LOGIN)).status, 401, `value ${JSON.stringify(v)}`)
    } finally { t.close() }
  }
})

test('on: POST, PUT, PATCH and DELETE get 503 with the maintenance body and Retry-After 30', async () => {
  const t = testDb()
  try {
    const env = testEnv(t, { MAINTENANCE_READONLY: '1' })
    const id = crypto.randomUUID()
    const calls: [string, string][] = [
      ['POST', '/api/v1/assets'], ['PUT', `/api/v1/assets/${id}/personal-data`],
      ['PATCH', `/api/v1/assets/${id}`], ['DELETE', `/api/v1/assets/${id}`],
    ]
    for (const [m, p] of calls) {
      const res = await callApi(env, m, p, m === 'DELETE' ? {} : { body: {} })
      assert.equal(res.status, 503, `${m} ${p}`)
      assert.deepEqual(await res.json(), BODY)
      assert.equal(res.headers.get('retry-after'), '30')
    }
  } finally { t.close() }
})

test('on: the 503 comes before auth', async () => {
  const t = testDb()
  try {
    const env = testEnv(t, { MAINTENANCE_READONLY: '1' })
    assert.equal((await callApi(env, 'POST', '/api/v1/assets', { body: {} })).status, 503)
  } finally { t.close() }
})

test('on: login is paused and writes nothing', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'erin', passwordHash: await testPasswordHash() })
    const count = () => (t.raw.prepare('SELECT COUNT(*) AS n FROM audit_logs').get() as { n: number }).n
    const wrong = { body: { username: 'erin', password: 'wrong-password' } }
    // control: flag off, a wrong password for an existing user is 401 and writes one auth.login_failed row
    const c0 = count()
    assert.equal((await callApi(testEnv(t), 'POST', '/api/v1/auth/login', wrong)).status, 401)
    assert.equal(count(), c0 + 1)
    // flag on: the same call is 503 and writes nothing
    const c1 = count()
    assert.equal((await callApi(testEnv(t, { MAINTENANCE_READONLY: '1' }), 'POST', '/api/v1/auth/login', wrong)).status, 503)
    assert.equal(count(), c1)
  } finally { t.close() }
})

test('on: the agent heartbeat and ingest are 503 and change no row', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const [a] = await t.db.insert(agents).values({ tenantId, name: 'pc-01', apiKeyHash: await sha(KEY) }).returning()
    const row = () => JSON.stringify(t.raw.prepare('SELECT * FROM agents WHERE agent_id = ?').get(a!.agentId))
    const headers = { Authorization: `Bearer ${KEY}` }
    const hbPath = `/api/v1/agents/${a!.agentId}/heartbeat`
    // control: flag off, the heartbeat changes the agents row
    const r0 = row()
    assert.equal((await callApi(testEnv(t), 'POST', hbPath, { headers, body: {} })).status, 200)
    const r1 = row()
    assert.notEqual(r1, r0)
    // flag on: both calls are 503 and the row is identical
    const env = testEnv(t, { MAINTENANCE_READONLY: '1' })
    assert.equal((await callApi(env, 'POST', hbPath, { headers, body: {} })).status, 503)
    assert.equal((await callApi(env, 'POST', '/api/v1/scans/ingest', { headers, body: {} })).status, 503)
    assert.equal(row(), r1)
  } finally { t.close() }
})

test('on: GET, HEAD and OPTIONS are untouched', async () => {
  const t = testDb()
  try {
    const env = testEnv(t, { MAINTENANCE_READONLY: '1' })
    const tenantId = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner' })
    const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'owner' })
    assert.equal((await callApi(env, 'GET', '/api/v1/assets', { headers })).status, 200)
    assert.equal((await callApi(env, 'HEAD', '/health')).status, 200)
    const pre = await callApi(env, 'OPTIONS', '/api/v1/assets', { headers: { Origin: ORIGIN, 'Access-Control-Request-Method': 'POST' } })
    assert.equal(pre.status, 204)
    assert.equal(pre.headers.get('access-control-allow-origin'), ORIGIN)
  } finally { t.close() }
})

test('on: an existing sign-in keeps working for reads', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const tenantId = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'dave' })
    const headers = await authHeaders(env, { userId, role: 'tenant_user', tenantId, username: 'dave' })
    env.MAINTENANCE_READONLY = '1'
    assert.equal((await callApi(env, 'GET', '/api/v1/auth/me', { headers })).status, 200)
  } finally { t.close() }
})

test('on: the 503 carries CORS and security headers', async () => {
  const t = testDb()
  try {
    const env = testEnv(t, { MAINTENANCE_READONLY: '1' })
    const res = await callApi(env, 'POST', '/api/v1/assets', { headers: { Origin: ORIGIN }, body: {} })
    assert.equal(res.status, 503)
    assert.equal(res.headers.get('access-control-allow-origin'), ORIGIN)
    assert.ok(res.headers.get('strict-transport-security'))
  } finally { t.close() }
})

test('on: a refused write does not signal the graph sync', async () => {
  const t = testDb()
  try {
    const env = testEnv(t, { MAINTENANCE_READONLY: '1' })
    const bg: Promise<unknown>[] = []
    await callApi(env, 'POST', '/api/v1/assets', { body: {}, background: bg })
    await Promise.all(bg)
    assert.deepEqual(env.ADVISORY_QUEUE.sent, [])
  } finally { t.close() }
})

// Cron and queue handlers write to D1 too: the same flag holds them (src/index.ts scheduled and queue exports).
const CRON = { cron: '0 16 * * *' } as ScheduledController
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext
const sentTypes = (env: ReturnType<typeof testEnv>) => (env.ADVISORY_QUEUE.sent as { type?: string }[]).map((q) => q.type)
const countRows = (t: ReturnType<typeof testDb>) => (t.raw.prepare('SELECT (SELECT COUNT(*) FROM events) + (SELECT COUNT(*) FROM posture_metrics) AS n').get() as { n: number }).n

function fakeMsg(body: unknown) {
  const m = { body, acked: 0, retried: 0, ack() { m.acked++ }, retry() { m.retried++ } }
  return m
}
function fakeBatch(messages: ReturnType<typeof fakeMsg>[]) {
  const retryAll: unknown[] = []
  const b = { messages, retryAll: (o?: unknown) => { retryAll.push(o) }, ackAll() { throw new Error('ackAll must not be called') } }
  return { b: b as unknown as MessageBatch<unknown>, retryAll }
}

test('on: scheduled does nothing', async () => {
  const t = testDb()
  const logs: string[] = []
  const log = console.log as unknown as ReturnType<typeof mock.fn>
  try {
    const env = testEnv(t, { MAINTENANCE_READONLY: '1' })
    const before0 = countRows(t)
    const calls0 = log.mock.callCount()
    await worker.scheduled(CRON, env, ctx)
    for (const c of log.mock.calls.slice(calls0)) logs.push(c.arguments.map(String).join(' '))
    assert.deepEqual(sentTypes(env), [])
    assert.equal(countRows(t), before0)
    assert.equal(logs.filter((l) => l === '[cron] paused (MAINTENANCE_READONLY)').length, 1)
  } finally { t.close() }
})

test('off: scheduled still runs', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    await worker.scheduled(CRON, env, ctx)
    assert.deepEqual(sentTypes(env), ['nightly'])
  } finally { t.close() }
})

test('on: queue retries the whole batch after PAUSED_QUEUE_DELAY_SECONDS (600) and writes nothing', async () => {
  const t = testDb()
  try {
    const env = testEnv(t, { MAINTENANCE_READONLY: '1' })
    const tenantId = await seedTenant(t.db)
    const before0 = countRows(t)
    const m = fakeMsg({ type: 'drift_check', assetIds: [crypto.randomUUID()] })
    const { b, retryAll } = fakeBatch([m])
    await worker.queue(b, env)
    assert.equal(PAUSED_QUEUE_DELAY_SECONDS, 600)
    assert.deepEqual(retryAll, [{ delaySeconds: 600 }])
    assert.deepEqual(sentTypes(env), [])
    assert.deepEqual([m.acked, m.retried], [0, 0])
    assert.equal(countRows(t), before0)
    assert.ok(tenantId)
  } finally { t.close() }
})

test('off: queue acks as before', async () => {
  const t = testDb()
  try {
    const env = testEnv(t)
    const m = fakeMsg({ type: 'drift_check', assetIds: [] })
    const { b, retryAll } = fakeBatch([m])
    await worker.queue(b, env)
    assert.equal(m.acked, 1)
    assert.deepEqual(retryAll, [])
  } finally { t.close() }
})
