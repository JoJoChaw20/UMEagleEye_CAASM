// The AI step of device identification on D1 (services/aiIdentify.ts, and POST /assets/ai-identify over it).
// The model is a stubbed fetch; the answers are written onto the devices' os_info.
import test, { mock } from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedTenant, seedUser } from '../db/testing/seed'
import { assets } from '../db/schema.d1'
import { identifyHosts, identifyHostsLater } from './aiIdentify'

const json = async (r: Response) => (await r.json()) as any
// the model answers every address it was asked about: a printer, with vendor and model unknown (null)
function modelFor(calls: { ips: string[] }[]): typeof fetch {
  return (async (_url: unknown, init?: RequestInit) => {
    const asked = JSON.parse(JSON.parse(String(init!.body)).messages[1].content) as { ip: string }[]
    calls.push({ ips: asked.map((h) => h.ip) })
    const hosts = asked.map((h) => ({ ip: h.ip, description: `A printer at ${h.ip}`, type: 'iot', suggestion: null, vendor: null, model: null, os: null, reason: 'port 9100' }))
    return new Response(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ hosts }) } }] }), { status: 200 })
  }) as typeof fetch
}

test('identifyHosts stores the answers on os_info, keeping its other keys and the null fields', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const env = testEnv(t, { OPENROUTER_API_KEY: 'k' })
    const a = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.9.0.1', hostname: 'print-1', osInfo: { name: 'Embedded', ports: [9100] } })
    const bare = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.9.0.2' })           // os_info is the column default
    await seedAsset(t.db, { tenantId: tenant, hostname: 'no address' })
    const calls: { ips: string[] }[] = []
    const stored = await identifyHosts(env, [{ assetId: a }, { assetId: bare }], { asked: true, fetchFn: modelFor(calls) })
    assert.equal(stored, 2)
    assert.equal(calls.length, 1)
    const [row] = await t.db.select().from(assets).where(eq(assets.assetId, a))
    const os = row!.osInfo as Record<string, any>
    assert.equal(os.name, 'Embedded')
    assert.deepEqual(os.ports, [9100])
    assert.equal(os.ai_description, 'A printer at 10.9.0.1')
    assert.equal(os.ai_identification.type, 'iot')
    assert.equal(os.ai_identification.vendor, null, 'a null answer stays null, as with jsonb ||')
    assert.ok('model' in os.ai_identification)
    assert.equal(typeof os.ai_evidence, 'string')
    assert.equal((await t.db.select().from(assets).where(eq(assets.assetId, bare)))[0]!.osInfo!['ai_description' as never], 'A printer at 10.9.0.2')
    // the same evidence is not asked again after an upload; a person's request asks anyway
    assert.equal(await identifyHosts(env, [{ assetId: a }], { fetchFn: modelFor(calls) }), 0)
    assert.equal(calls.length, 1)
    assert.equal(await identifyHosts(env, [{ assetId: a }], { asked: true, fetchFn: modelFor(calls) }), 1)
    assert.equal(calls.length, 2)
    // no key, nothing to ask
    assert.equal(await identifyHosts(testEnv(t), [{ assetId: a }], { asked: true, fetchFn: modelFor(calls) }), 0)
  } finally { t.close() }
})

test('identifyHosts looks up 130 assets in one parameter and asks about at most 60', async () => {
  const t = testDb()
  try {
    const tenant = await seedTenant(t.db)
    const ids: string[] = []
    for (let i = 0; i < 130; i++) ids.push(await seedAsset(t.db, { tenantId: tenant, ipAddress: `10.8.${Math.floor(i / 250)}.${i + 1}` }))
    const calls: { ips: string[] }[] = []
    const n = await identifyHosts(testEnv(t, { OPENROUTER_API_KEY: 'k' }), ids.map((assetId) => ({ assetId })), { asked: true, fetchFn: modelFor(calls) })
    assert.equal(n, 60)
    assert.equal(calls.length, 6)
    assert.equal(calls.every((c) => c.ips.length === 10), true)
  } finally { t.close() }
})

test('identifyHostsLater runs after the response and logs, not throws, when the model fails', async () => {
  const t = testDb()
  const err = mock.method(console, 'error', () => {})
  const log = mock.method(console, 'log', () => {})
  const fail = mock.method(globalThis, 'fetch', async () => new Response('no', { status: 500 }))
  try {
    const tenant = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.7.0.1' })
    const env = testEnv(t, { OPENROUTER_API_KEY: 'k' })
    let job: Promise<unknown> | undefined
    identifyHostsLater({ env, executionCtx: { waitUntil: (p) => { job = p } } }, [{ assetId: a }])
    await job
    assert.equal(fail.mock.callCount(), 1)
    assert.equal(err.mock.callCount(), 0)
    const os = (await t.db.select().from(assets).where(eq(assets.assetId, a)))[0]!.osInfo as Record<string, unknown>
    assert.deepEqual(Object.keys(os).sort(), ['ai_failed_at', 'ai_failed_evidence'], 'no answer stored, only the failure mark')
    identifyHostsLater({ env: testEnv(t), executionCtx: { waitUntil: () => { throw new Error('none') } } }, [{ assetId: a }])   // no key: nothing runs
  } finally { fail.mock.restore(); err.mock.restore(); log.mock.restore(); t.close() }
})

test('a failed call is not repeated by uploads for 24 h (same evidence); a person, new evidence or the next day asks again', async () => {
  const t = testDb()
  const log = mock.method(console, 'log', () => {})
  try {
    const tenant = await seedTenant(t.db)
    const env = testEnv(t, { OPENROUTER_API_KEY: 'k' })
    const a = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.5.0.1', hostname: 'cam-1' })
    const b = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.5.0.2', hostname: 'cam-2' })
    let refused = 0
    const quota = (async () => { refused++; return new Response('{"error":{"message":"usage limits"}}', { status: 400 }) }) as typeof fetch
    assert.equal(await identifyHosts(env, [{ assetId: a }, { assetId: b }], { fetchFn: quota }), 0)
    assert.equal(refused, 1)
    // the next uploads leave both alone
    assert.equal(await identifyHosts(env, [{ assetId: a }, { assetId: b }], { fetchFn: quota }), 0)
    assert.equal(refused, 1)
    // a person's request still asks
    const calls: { ips: string[] }[] = []
    assert.equal(await identifyHosts(env, [{ assetId: a }], { asked: true, fetchFn: modelFor(calls) }), 1)
    assert.equal(calls.length, 1)
    // new evidence (a new hostname) is asked about by an upload
    await t.db.update(assets).set({ hostname: 'cam-2-renamed' }).where(eq(assets.assetId, b))
    assert.equal(await identifyHosts(env, [{ assetId: b }], { fetchFn: modelFor(calls) }), 1)
    // a mark older than 24 h no longer holds the device back
    const c = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.5.0.3' })
    await identifyHosts(env, [{ assetId: c }], { fetchFn: quota })
    const [row] = await t.db.select().from(assets).where(eq(assets.assetId, c))
    const old = new Date(Date.now() - 25 * 3600_000).toISOString()
    await t.db.update(assets).set({ osInfo: { ...(row!.osInfo as object), ai_failed_at: old } as never }).where(eq(assets.assetId, c))
    assert.equal(await identifyHosts(env, [{ assetId: c }], { fetchFn: modelFor(calls) }), 1)
    // a device the model left out is marked too; a timeout marks its whole call
    const d = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.5.0.4' })
    const e = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.5.0.5' })
    const onlyD = (async () => new Response(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ hosts: [
      { ip: '10.5.0.4', description: 'A camera', type: 'iot', suggestion: null, vendor: null, model: null, os: null, reason: 'rtsp' }] }) } }] }),
      { status: 200 })) as typeof fetch
    assert.equal(await identifyHosts(env, [{ assetId: d }, { assetId: e }], { fetchFn: onlyD }), 1)
    const osE = (await t.db.select().from(assets).where(eq(assets.assetId, e)))[0]!.osInfo as Record<string, unknown>
    assert.equal(typeof osE.ai_failed_evidence, 'string')
    const f = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.5.0.6' })
    const err = mock.method(console, 'error', () => {})
    const late = (async () => { throw new DOMException('timed out', 'TimeoutError') }) as typeof fetch
    try { assert.equal(await identifyHosts(env, [{ assetId: f }], { fetchFn: late }), 0) } finally { err.mock.restore() }
    const osF = (await t.db.select().from(assets).where(eq(assets.assetId, f)))[0]!.osInfo as Record<string, unknown>
    assert.equal(typeof osF.ai_failed_at, 'string')
  } finally { log.mock.restore(); t.close() }
})

test('the owner of a device (a person, under PDPA) is never sent to the model provider', async () => {
  const t = testDb()
  const log = mock.method(console, 'log', () => {})
  try {
    const tenant = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.4.0.1', hostname: 'finance-laptop', owner: 'Siti Aminah' })
    const bodies: string[] = []
    const model = (async (_url: unknown, init?: RequestInit) => {
      bodies.push(String(init!.body))
      return new Response(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ hosts: [] }) } }] }), { status: 200 })
    }) as typeof fetch
    await identifyHosts(testEnv(t, { OPENROUTER_API_KEY: 'k' }), [{ assetId: a }], { asked: true, fetchFn: model })
    assert.equal(bodies.length, 1)
    assert.ok(bodies[0]!.includes('finance-laptop'), 'the device evidence is sent')
    assert.ok(!bodies[0]!.includes('Siti Aminah'), 'its owner is not')
    assert.ok(!bodies[0]!.includes('owner'), 'nor an owner field')
  } finally { log.mock.restore(); t.close() }
})

test('POST /assets/ai-identify answers with how many it stored', async () => {
  const t = testDb()
  const errors = catchErrors()
  const log = mock.method(console, 'log', () => {})
  const calls: { ips: string[] }[] = []
  const stub = mock.method(globalThis, 'fetch', modelFor(calls))
  try {
    const tenant = await seedTenant(t.db)
    const env = testEnv(t, { OPENROUTER_API_KEY: 'k' })
    const userId = await seedUser(t.db, { tenantId: tenant, role: 'tenant_superadmin', username: 'boss' })
    const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId: tenant, username: 'boss' })
    const a = await seedAsset(t.db, { tenantId: tenant, ipAddress: '10.6.0.1', hostname: 'cam', osInfo: { name: 'x' } })
    const listed = await seedAsset(t.db, { tenantId: tenant, hostname: 'listed only' })
    const res = await callApi(env, 'POST', '/api/v1/assets/ai-identify', { headers, body: { asset_ids: [a, listed] } })
    assert.equal(res.status, 200)
    assert.deepEqual(await json(res), { asked: 1, answered: 1, skipped: 1 })
    assert.equal(stub.mock.callCount(), 1)
    const os = (await t.db.select().from(assets).where(eq(assets.assetId, a)))[0]!.osInfo as Record<string, unknown>
    assert.equal(os.ai_description, 'A printer at 10.6.0.1')
    assert.equal(os.name, 'x')
    assert.deepEqual(errors.messages, [])
  } finally { stub.mock.restore(); log.mock.restore(); errors.restore(); t.close() }
})
