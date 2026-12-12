// Ownership routes (routes/ownership.ts) on D1: view, transfer (start, accept, decline, cancel), recovery plan,
// emergency recovery (start, approve, cancel) and the platform restore.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { TEST_PASSWORD, freshCode, seedLogin, seedTenant } from '../db/testing/seed'
import { ownershipRecoveries, ownershipTransfers, tenantNotices, tenantRecoveryPlans, users } from '../db/schema.d1'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const json = async (r: Response) => (await r.json()) as Record<string, any>
type Person = Awaited<ReturnType<typeof seedLogin>>

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db)
  const mk = (username: string, role: 'tenant_superadmin' | 'tenant_user') => seedLogin(t.db, { tenantId, role, username, email: `${username}@example.com` })
  const owner = await mk('owner', 'tenant_superadmin')
  const heir = await mk('heir', 'tenant_user')
  const ap1 = await mk('ap1', 'tenant_user')
  const ap2 = await mk('ap2', 'tenant_user')
  const as = async (p: Person, role = 'tenant_user') => authHeaders(env, { userId: p.userId, role, tenantId, username: p.username })
  const step = async (p: Person) => ({ password: TEST_PASSWORD, code: await freshCode(t.db, p.userId, p.secret) })
  const url = (s: string) => `/api/v1/tenants/${tenantId}/ownership${s}`
  const roleOf = (id: string) => (t.raw.prepare('SELECT role FROM users WHERE user_id = ?').get(id) as { role: string }).role
  return { t, env, tenantId, owner, heir, ap1, ap2, as, step, url, roleOf }
}

test('GET ownership: names, booleans and dates, with a pending transfer', async () => {
  const w = await world()
  try {
    const none = await callApi(w.env, 'GET', w.url(''), { headers: await w.as(w.owner, 'tenant_superadmin') })
    assert.equal(none.status, 200)
    const v = await json(none)
    assert.equal(v.owner.username, 'owner')
    const start = await callApi(w.env, 'POST', w.url('/transfer'), {
      headers: await w.as(w.owner, 'tenant_superadmin'),
      body: { to_user_id: w.heir.userId, after: { mode: 'stay', actions: ['asset.view'] }, ...(await w.step(w.owner)) },
    })
    assert.equal(start.status, 201)
    const started = await json(start)
    assert.match(started.expires_at, ISO)
    const view = await json(await callApi(w.env, 'GET', w.url(''), { headers: await w.as(w.heir) }))
    assert.ok(JSON.stringify(view).includes(started.transfer_id))
    // other tenants' users are refused
    const other = await seedTenant(w.t.db)
    const stranger = await seedLogin(w.t.db, { tenantId: other, role: 'tenant_user', username: 'stranger' })
    assert.equal((await callApi(w.env, 'GET', w.url(''), { headers: await authHeaders(w.env, { userId: stranger.userId, role: 'tenant_user', tenantId: other, username: 'stranger' }) })).status, 403)
  } finally { w.t.close() }
})

test('transfer: start, a second start is refused, accept swaps the owner, notices and audit follow', async () => {
  const w = await world()
  try {
    const ownerH = await w.as(w.owner, 'tenant_superadmin')
    const body = async () => ({ to_user_id: w.heir.userId, after: { mode: 'stay', actions: ['asset.view'] }, ...(await w.step(w.owner)) })
    assert.equal((await callApi(w.env, 'POST', w.url('/transfer'), { headers: ownerH, body: await body() })).status, 201)
    assert.equal((await callApi(w.env, 'POST', w.url('/transfer'), { headers: ownerH, body: await body() })).status, 409)
    const request = await w.t.db.select().from(tenantNotices).where(eq(tenantNotices.kind, 'transfer_request'))
    assert.equal(request.length, 1)
    assert.ok(request[0]!.expiresAt instanceof Date)

    const accept = await callApi(w.env, 'POST', w.url('/transfer/accept'), { headers: await w.as(w.heir), body: await w.step(w.heir) })
    assert.equal(accept.status, 200)
    assert.equal(w.roleOf(w.heir.userId), 'tenant_superadmin')
    assert.equal(w.roleOf(w.owner.userId), 'tenant_user')
    const kinds = (await w.t.db.select({ k: tenantNotices.kind }).from(tenantNotices)).map((r) => r.k).sort()
    assert.deepEqual(kinds, ['owner_checklist', 'ownership_changed', 'transfer_request'])
    const [transfer] = await w.t.db.select().from(ownershipTransfers)
    assert.equal(transfer!.status, 'accepted')
    const former = await w.t.db.select().from(users).where(eq(users.userId, w.owner.userId))
    assert.deepEqual(former[0]!.actions, ['asset.view'])
    // no pending transfer any more
    assert.equal((await callApi(w.env, 'POST', w.url('/transfer/accept'), { headers: await w.as(w.heir, 'tenant_superadmin'), body: await w.step(w.heir) })).status, 409)
  } finally { w.t.close() }
})

test('transfer: decline and cancel only act on a live pending transfer', async () => {
  const w = await world()
  try {
    const ownerH = await w.as(w.owner, 'tenant_superadmin')
    const start = async () => callApi(w.env, 'POST', w.url('/transfer'), {
      headers: ownerH, body: { to_user_id: w.heir.userId, after: { mode: 'deactivate_now' }, ...(await w.step(w.owner)) },
    })
    assert.equal((await start()).status, 201)
    assert.equal((await callApi(w.env, 'POST', w.url('/transfer/decline'), { headers: await w.as(w.heir), body: {} })).status, 200)
    assert.equal((await w.t.db.select().from(ownershipTransfers))[0]!.status, 'declined')
    assert.equal((await callApi(w.env, 'POST', w.url('/transfer/decline'), { headers: await w.as(w.heir), body: {} })).status, 409)
    assert.equal((await start()).status, 201)
    assert.equal((await callApi(w.env, 'DELETE', w.url('/transfer'), { headers: ownerH })).status, 200)
    assert.equal((await callApi(w.env, 'DELETE', w.url('/transfer'), { headers: ownerH })).status, 409)
    const statuses = (await w.t.db.select({ s: ownershipTransfers.status }).from(ownershipTransfers)).map((r) => r.s).sort()
    assert.deepEqual(statuses, ['cancelled', 'declined'])
  } finally { w.t.close() }
})

test('recovery plan, start, two approvals (immediate reason) and completion', async () => {
  const w = await world()
  try {
    const ownerH = await w.as(w.owner, 'tenant_superadmin')
    const plan = await callApi(w.env, 'PUT', w.url('/recovery-plan'), {
      headers: ownerH, body: { successor_id: w.heir.userId, approver_ids: [w.ap1.userId, w.ap2.userId], ...(await w.step(w.owner)) },
    })
    assert.equal(plan.status, 200)
    // saving the plan again takes the upsert path
    const again = await callApi(w.env, 'PUT', w.url('/recovery-plan'), {
      headers: ownerH, body: { successor_id: w.heir.userId, approver_ids: [w.ap2.userId, w.ap1.userId], ...(await w.step(w.owner)) },
    })
    assert.equal(again.status, 200)
    const [row] = await w.t.db.select().from(tenantRecoveryPlans)
    assert.equal(row!.approver1Id, w.ap2.userId)
    assert.ok(row!.updatedAt instanceof Date)

    const start = await callApi(w.env, 'POST', w.url('/recovery'), { headers: await w.as(w.heir), body: { reason: 'terminated', ...(await w.step(w.heir)) } })
    assert.equal(start.status, 201)
    assert.equal((await callApi(w.env, 'POST', w.url('/recovery'), { headers: await w.as(w.heir), body: { reason: 'terminated', ...(await w.step(w.heir)) } })).status, 409)
    const a1 = await callApi(w.env, 'POST', w.url('/recovery/approve'), { headers: await w.as(w.ap2), body: await w.step(w.ap2) })
    assert.equal(a1.status, 200)
    assert.equal((await json(a1)).status, 'awaiting_approval')
    assert.equal((await callApi(w.env, 'POST', w.url('/recovery/approve'), { headers: await w.as(w.ap2), body: await w.step(w.ap2) })).status, 409)
    const a2 = await callApi(w.env, 'POST', w.url('/recovery/approve'), { headers: await w.as(w.ap1), body: await w.step(w.ap1) })
    assert.equal(a2.status, 200)
    assert.equal((await json(a2)).status, 'completed')
    assert.equal(w.roleOf(w.heir.userId), 'tenant_superadmin')
    assert.equal(w.roleOf(w.owner.userId), 'tenant_user')
    const [rec] = await w.t.db.select().from(ownershipRecoveries)
    assert.equal(rec!.status, 'completed')
    assert.ok(rec!.approver1At instanceof Date && rec!.approver2At instanceof Date)
  } finally { w.t.close() }
})

test('recovery with a 72-hour hold: the owner can cancel (disputed), or it completes when the hold ends', async () => {
  const w = await world()
  try {
    await w.t.db.insert(tenantRecoveryPlans).values({ tenantId: w.tenantId, successorId: w.heir.userId, approver1Id: w.ap1.userId, approver2Id: w.ap2.userId })
    const start = async () => callApi(w.env, 'POST', w.url('/recovery'), { headers: await w.as(w.heir), body: { reason: 'resigned', ...(await w.step(w.heir)) } })
    assert.equal((await start()).status, 201)
    for (const p of [w.ap1, w.ap2]) {
      assert.equal((await callApi(w.env, 'POST', w.url('/recovery/approve'), { headers: await w.as(p), body: await w.step(p) })).status, 200)
    }
    const [hold] = await w.t.db.select().from(ownershipRecoveries)
    assert.equal(hold!.status, 'on_hold')
    assert.ok(hold!.holdUntil instanceof Date)
    assert.equal((await w.t.db.select().from(tenantNotices).where(eq(tenantNotices.kind, 'recovery_hold'))).length, 1)
    const cancel = await callApi(w.env, 'POST', w.url('/recovery/cancel'), { headers: await w.as(w.owner, 'tenant_superadmin'), body: await w.step(w.owner) })
    assert.equal(cancel.status, 200)
    assert.equal((await json(cancel)).status, 'disputed')
    assert.equal((await w.t.db.select().from(ownershipRecoveries))[0]!.status, 'disputed')
    assert.equal(w.roleOf(w.owner.userId), 'tenant_superadmin')
    assert.equal((await w.t.db.select().from(tenantNotices).where(eq(tenantNotices.kind, 'recovery_disputed'))).length, 3)

    // a second recovery: the hold ends, the next read settles it
    await w.t.db.delete(ownershipRecoveries)
    assert.equal((await start()).status, 201)
    for (const p of [w.ap1, w.ap2]) await callApi(w.env, 'POST', w.url('/recovery/approve'), { headers: await w.as(p), body: await w.step(p) })
    w.t.raw.prepare("UPDATE ownership_recoveries SET hold_until = '2020-01-01T00:00:00.000Z'").run()
    const view = await callApi(w.env, 'GET', w.url(''), { headers: await w.as(w.ap1) })
    assert.equal(view.status, 200)
    assert.equal(w.roleOf(w.heir.userId), 'tenant_superadmin', 'reading settled the ended hold')
    assert.equal((await w.t.db.select().from(ownershipRecoveries))[0]!.status, 'completed')
    assert.equal((await json(view)).owner.username, 'heir')
  } finally { w.t.close() }
})

test('platform restore: the platform superadmin names a new owner; the old owner is demoted and suspended', async () => {
  const w = await world()
  try {
    const platform = await seedLogin(w.t.db, { tenantId: null, role: 'superadmin', username: 'root' })
    const headers = await authHeaders(w.env, { userId: platform.userId, role: 'superadmin', tenantId: null, username: 'root' })
    const res = await callApi(w.env, 'POST', w.url('/restore'), {
      headers, body: { email: 'fresh@example.com', username: 'fresh', ...(await w.step(platform)) },
    })
    assert.equal(res.status, 201)
    const out = await json(res)
    assert.equal(out.action, 'created')
    assert.equal(w.roleOf(w.owner.userId), 'tenant_user')
    assert.equal(w.roleOf(out.user_id), 'tenant_superadmin')
    const [old] = await w.t.db.select().from(users).where(eq(users.userId, w.owner.userId))
    assert.equal(old!.isActive, false)
    assert.ok(old!.sessionsValidAfter instanceof Date)
    const kinds = (await w.t.db.select({ k: tenantNotices.kind }).from(tenantNotices)).map((r) => r.k)
    assert.ok(kinds.includes('ownership_restored') && kinds.includes('owner_checklist'))
    // restoring to an existing account that belongs to another tenant is refused
    const other = await seedTenant(w.t.db)
    await seedLogin(w.t.db, { tenantId: other, role: 'tenant_user', username: 'elsewhere', email: 'elsewhere@example.com' })
    const refused = await callApi(w.env, 'POST', w.url('/restore'), { headers, body: { email: 'elsewhere@example.com', ...(await w.step(platform)) } })
    assert.equal(refused.status, 403)
  } finally { w.t.close() }
})
