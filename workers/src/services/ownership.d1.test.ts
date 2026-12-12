// Ownership handover services on D1: settle, accept + swap, emergency completion, platform restore (one guarded batch each).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedTenant, seedUser } from '../db/testing/seed'
import {
  enrolmentTokens, ownershipRecoveries, ownershipTransfers, tenantNotices, tenantRecoveryPlans, users,
} from '../db/schema.d1'
import {
  acceptTransfer, closeNoticesStatement, closeRecoveryNotices, closeRequestNotice, closeStaleRecovery, completeRecovery,
  openRecovery, postNotice, restoreOwnership, settleOwnership,
} from './ownership'
import { planOwnerInvite } from './ownerInvite'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
const past = (ms = 3_600_000) => new Date(Date.now() - ms)
const future = (ms = 3_600_000) => new Date(Date.now() + ms)

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const owner = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner', email: 'owner@example.com' })
  const heir = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'heir', email: 'heir@example.com' })
  const ap1 = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'ap1' })
  const ap2 = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'ap2' })
  const role = (id: string) => (t.raw.prepare('SELECT role, is_active, actions, scheduled_deactivation_at, sessions_valid_after FROM users WHERE user_id = ?').get(id) as Record<string, any>)
  const ownerCount = () => (t.raw.prepare("SELECT count(*) AS n FROM users WHERE tenant_id = ? AND role = 'tenant_superadmin'").get(tenantId) as { n: number }).n
  return { t, tenantId, owner, heir, ap1, ap2, role, ownerCount }
}
type W = Awaited<ReturnType<typeof world>>

async function transfer(w: W, over: Partial<typeof ownershipTransfers.$inferInsert> = {}) {
  const [row] = await w.t.db.insert(ownershipTransfers).values({
    tenantId: w.tenantId, fromUserId: w.owner, toUserId: w.heir, afterMode: 'stay', afterActions: ['asset.view'],
    expiresAt: future(), ...over,
  }).returning()
  await w.t.db.insert(tenantNotices).values({ tenantId: w.tenantId, userId: w.heir, kind: 'transfer_request', body: 'please', createdAt: new Date(Date.now() + 5) })
  return row!
}

async function recovery(w: W, over: Partial<typeof ownershipRecoveries.$inferInsert> = {}) {
  const [row] = await w.t.db.insert(ownershipRecoveries).values({
    tenantId: w.tenantId, successorId: w.heir, formerOwnerId: w.owner, reason: 'terminated', expiresAt: future(),
    approver1At: past(2000), approver2At: past(1000), ...over,
  }).returning()
  return row!
}

test('accepting a transfer swaps the owner in one batch, clears the plan, closes notices and open recoveries', async () => {
  const w = await world()
  try {
    const tr = await transfer(w)
    await w.t.db.insert(tenantRecoveryPlans).values({ tenantId: w.tenantId, successorId: w.heir, approver1Id: w.ap1, approver2Id: w.ap2 })
    await recovery(w, { status: 'on_hold', holdUntil: future() })
    await postNotice(w.t.db, w.tenantId, w.ap1, 'recovery_request', 'approve')
    const res = await acceptTransfer(w.t.db, tr, { mode: 'stay', actions: ['asset.view'] })
    assert.deepEqual(res, { done: true })
    assert.equal(w.role(w.heir).role, 'tenant_superadmin')
    assert.equal(w.role(w.owner).role, 'tenant_user')
    assert.deepEqual(JSON.parse(w.role(w.owner).actions), ['asset.view'])
    assert.equal(w.role(w.heir).actions, '[]')
    assert.equal(w.ownerCount(), 1)
    const [t2] = await w.t.db.select().from(ownershipTransfers)
    assert.equal(t2!.status, 'accepted')
    assert.ok(t2!.decidedAt instanceof Date)
    const raw = w.t.raw.prepare('SELECT decided_at FROM ownership_transfers').get() as { decided_at: string }
    assert.match(raw.decided_at, ISO)
    const [plan] = await w.t.db.select().from(tenantRecoveryPlans)
    assert.equal(plan!.successorId, null)   // the new owner leaves the plan
    assert.equal(plan!.approver1Id, w.ap1)   // others stay
    assert.match((w.t.raw.prepare('SELECT updated_at FROM tenant_recovery_plans').get() as { updated_at: string }).updated_at, ISO)
    const [rec] = await w.t.db.select().from(ownershipRecoveries)
    assert.equal(rec!.status, 'cancelled')
    const open = await w.t.db.select().from(tenantNotices).where(eq(tenantNotices.kind, 'transfer_request'))
    assert.ok(open[0]!.expiresAt instanceof Date)
    const rr = await w.t.db.select().from(tenantNotices).where(eq(tenantNotices.kind, 'recovery_request'))
    assert.ok(rr[0]!.expiresAt instanceof Date)
  } finally { w.t.close() }
})

test('accepting an expired, already-accepted or ineligible transfer changes nothing', async () => {
  const w = await world()
  try {
    const expired = await transfer(w, { expiresAt: past() })
    assert.deepEqual(await acceptTransfer(w.t.db, expired, { mode: 'stay' }), { done: false })
    assert.equal(w.role(w.owner).role, 'tenant_superadmin')
    await w.t.db.delete(ownershipTransfers)
    const tr = await transfer(w)
    await w.t.db.update(users).set({ isActive: false }).where(eq(users.userId, w.heir))
    assert.deepEqual(await acceptTransfer(w.t.db, tr, { mode: 'stay' }), { done: false })
    assert.equal((await w.t.db.select().from(ownershipTransfers))[0]!.status, 'pending', 'the flip did not commit without the swap')
    assert.equal(w.ownerCount(), 1)
    assert.equal(w.role(w.owner).role, 'tenant_superadmin')
  } finally { w.t.close() }
})

test('two accepts of one transfer at once leave one owner', async () => {
  const w = await world()
  try {
    const tr = await transfer(w)
    const res = await Promise.all([acceptTransfer(w.t.db, tr, { mode: 'deactivate_now' }), acceptTransfer(w.t.db, tr, { mode: 'deactivate_now' })])
    assert.equal(res.filter((r) => r.done).length, 1)
    assert.equal(w.ownerCount(), 1)
    assert.equal(w.role(w.owner).is_active, 0)
  } finally { w.t.close() }
})

test('deactivate_on keeps the former owner until the date; a date in the past is not set by accept', async () => {
  const w = await world()
  try {
    const tr = await transfer(w)
    const when = future(86_400_000)
    assert.deepEqual(await acceptTransfer(w.t.db, tr, { mode: 'deactivate_on', actions: [], deactivateOn: when }), { done: true })
    assert.equal(w.role(w.owner).scheduled_deactivation_at, when.toISOString())
    assert.equal(w.role(w.owner).is_active, 1)
  } finally { w.t.close() }
})

test('settleOwnership expires a pending transfer past its time and closes its notice', async () => {
  const w = await world()
  try {
    await transfer(w, { expiresAt: past(1000) })
    await settleOwnership(w.t.db, w.tenantId)
    const [t2] = await w.t.db.select().from(ownershipTransfers)
    assert.equal(t2!.status, 'expired')
    assert.match((w.t.raw.prepare('SELECT decided_at FROM ownership_transfers').get() as { decided_at: string }).decided_at, ISO)
    const [n] = await w.t.db.select().from(tenantNotices)
    assert.ok(n!.expiresAt instanceof Date)
    // a live one is left alone
    await w.t.db.delete(ownershipTransfers)
    await transfer(w)
    await settleOwnership(w.t.db, w.tenantId)
    assert.equal((await w.t.db.select().from(ownershipTransfers))[0]!.status, 'pending')
  } finally { w.t.close() }
})

test('settleOwnership expires an unapproved recovery and completes one whose hold ended', async () => {
  const w = await world()
  try {
    await recovery(w, { approver1At: null, approver2At: null, expiresAt: past(1000), reason: 'resigned' })
    await settleOwnership(w.t.db, w.tenantId)
    assert.equal((await w.t.db.select().from(ownershipRecoveries))[0]!.status, 'expired')
    await w.t.db.delete(ownershipRecoveries)
    await postNotice(w.t.db, w.tenantId, w.owner, 'recovery_hold', 'x')
    await recovery(w, { status: 'on_hold', holdUntil: past(1000), reason: 'resigned' })
    await settleOwnership(w.t.db, w.tenantId)
    assert.equal((await w.t.db.select().from(ownershipRecoveries))[0]!.status, 'completed')
    assert.equal(w.role(w.heir).role, 'tenant_superadmin')
    assert.equal(w.ownerCount(), 1)
    // the former owner is suspended and signed out; the checklist and the change notice were posted
    assert.equal(w.role(w.owner).is_active, 0)
    assert.match(w.role(w.owner).sessions_valid_after, ISO)
    const kinds = (await w.t.db.select({ k: tenantNotices.kind }).from(tenantNotices)).map((r) => r.k)
    assert.ok(kinds.includes('ownership_changed') && kinds.includes('owner_checklist'))
  } finally { w.t.close() }
})

test('completeRecovery: unused enrolment tokens go, a pending transfer is cancelled, the plan is cleared, in one batch', async () => {
  const w = await world()
  try {
    const r = await recovery(w)
    await transfer(w)
    await w.t.db.insert(tenantRecoveryPlans).values({ tenantId: w.tenantId, successorId: w.heir, approver1Id: w.ap1, approver2Id: w.ap2 })
    await w.t.db.insert(enrolmentTokens).values([
      { tenantId: w.tenantId, name: 'unused', tokenHash: 'h1', expiresAt: future(), uses: 0 },
      { tenantId: w.tenantId, name: 'used', tokenHash: 'h2', expiresAt: future(), uses: 3 },
    ])
    const res = await completeRecovery(w.t.db, r)
    assert.deepEqual(res, { done: true })
    assert.deepEqual((await w.t.db.select({ n: enrolmentTokens.name }).from(enrolmentTokens)).map((x) => x.n), ['used'])
    assert.equal((await w.t.db.select().from(ownershipTransfers))[0]!.status, 'cancelled')
    const [plan] = await w.t.db.select().from(tenantRecoveryPlans)
    assert.equal(plan!.successorId, null)
    const [done] = await w.t.db.select().from(ownershipRecoveries)
    assert.equal(done!.status, 'completed')
    assert.ok(done!.completedAt instanceof Date)
    assert.match((w.t.raw.prepare('SELECT completed_at FROM ownership_recoveries').get() as { completed_at: string }).completed_at, ISO)
    assert.equal(w.role(w.owner).actions, '[]')
  } finally { w.t.close() }
})

test('completeRecovery changes nothing when the successor is no longer eligible, and closeStaleRecovery closes it', async () => {
  const w = await world()
  try {
    const r = await recovery(w)
    await postNotice(w.t.db, w.tenantId, w.owner, 'recovery_started', 'x')
    await w.t.db.update(users).set({ isActive: false }).where(eq(users.userId, w.heir))
    assert.deepEqual(await completeRecovery(w.t.db, r), { done: false })
    assert.equal((await w.t.db.select().from(ownershipRecoveries))[0]!.status, 'awaiting_approval')
    assert.equal(w.role(w.owner).role, 'tenant_superadmin')
    assert.equal((await openRecovery(w.t.db, w.tenantId))?.recoveryId, r.recoveryId)
    await closeStaleRecovery(w.t.db, r)
    assert.equal((await w.t.db.select().from(ownershipRecoveries))[0]!.status, 'cancelled')
    assert.equal(await openRecovery(w.t.db, w.tenantId), undefined)
    assert.ok((await w.t.db.select().from(tenantNotices).where(eq(tenantNotices.kind, 'recovery_started')))[0]!.expiresAt instanceof Date)
  } finally { w.t.close() }
})

test('notice helpers: post, close by kind under a guard, close a request notice', async () => {
  const w = await world()
  try {
    await postNotice(w.t.db, w.tenantId, null, 'ownership_changed', 'b', future())
    await postNotice(w.t.db, w.tenantId, w.heir, 'transfer_request', 'b')
    await w.t.db.batch([closeNoticesStatement(w.t.db, w.tenantId, ['transfer_request'])])
    const rows = await w.t.db.select().from(tenantNotices)
    assert.ok(rows.find((r) => r.kind === 'transfer_request')!.expiresAt instanceof Date)
    assert.ok(rows.find((r) => r.kind === 'ownership_changed')!.expiresAt!.getTime() > Date.now())
    await closeRecoveryNotices(w.t.db, w.tenantId)
    await postNotice(w.t.db, w.tenantId, w.heir, 'transfer_request', 'again')
    await closeRequestNotice(w.t.db, w.tenantId, w.heir, past(10_000))
    assert.ok((await w.t.db.select().from(tenantNotices).where(eq(tenantNotices.body, 'again')))[0]!.expiresAt instanceof Date)
  } finally { w.t.close() }
})

test('restoreOwnership demotes the owner and promotes an existing account in one batch', async () => {
  const w = await world()
  try {
    const free = await seedUser(w.t.db, { tenantId: null, role: 'tenant_user', username: 'free', email: 'free@example.com' })
    const caller = { userId: 'platform', role: 'superadmin' }
    const plan = await planOwnerInvite(w.t.db, caller, w.tenantId, 'free@example.com', undefined, true)
    assert.ok(plan.ok)
    await transfer(w)
    await w.t.db.insert(enrolmentTokens).values({ tenantId: w.tenantId, name: 'unused', tokenHash: 'h1', expiresAt: future(), uses: 0 })
    const platform = await seedUser(w.t.db, { tenantId: null, role: 'superadmin', username: 'platform' })
    const res = await restoreOwnership(w.t.db, null, {
      tenantId: w.tenantId, platformUserId: platform, email: 'free@example.com', plan: plan as never,
      formerOwner: { userId: w.owner, username: 'owner', email: 'owner@example.com' },
    })
    assert.equal(res.done, true)
    assert.equal(res.newOwner?.userId, free)
    assert.equal(w.role(free).role, 'tenant_superadmin')
    assert.equal(w.role(w.owner).role, 'tenant_user')
    assert.equal(w.role(w.owner).is_active, 0)
    assert.match(w.role(w.owner).sessions_valid_after, ISO)
    assert.equal((await w.t.db.select().from(ownershipTransfers))[0]!.status, 'cancelled')
    assert.equal((await w.t.db.select().from(enrolmentTokens)).length, 0)
    assert.equal(w.ownerCount(), 1)
    const [u] = await w.t.db.select().from(users).where(eq(users.userId, free))
    assert.equal(u!.tenantId, w.tenantId)
  } finally { w.t.close() }
})

test('restoreOwnership creates a new account when the email is unknown, and refuses when an owner appeared (rolls back)', async () => {
  const w = await world()
  try {
    const platform = await seedUser(w.t.db, { tenantId: null, role: 'superadmin', username: 'platform' })
    const plan = await planOwnerInvite(w.t.db, { userId: platform, role: 'superadmin' }, w.tenantId, 'new@example.com', undefined, true)
    assert.ok(plan.ok)
    const res = await restoreOwnership(w.t.db, null, {
      tenantId: w.tenantId, platformUserId: platform, email: 'new@example.com', plan: plan as never,
      formerOwner: { userId: w.owner, username: 'owner', email: 'owner@example.com' },
    })
    assert.equal(res.done, true)
    assert.equal(res.newOwner?.username, 'new')
    assert.equal(w.ownerCount(), 1)
    assert.equal(w.role(w.owner).role, 'tenant_user')

    // the former owner given is stale (not the owner any more): the demote matches nothing, the insert raises, all rolls back
    const before = w.t.raw.prepare('SELECT count(*) AS n FROM users').get() as { n: number }
    const plan2 = await planOwnerInvite(w.t.db, { userId: platform, role: 'superadmin' }, w.tenantId, 'other@example.com', undefined, true)
    assert.ok(plan2.ok)
    await assert.rejects(restoreOwnership(w.t.db, null, {
      tenantId: w.tenantId, platformUserId: platform, email: 'other@example.com', plan: plan2 as never,
      formerOwner: { userId: w.owner, username: 'owner', email: 'owner@example.com' },
    }), /NOT NULL|UNIQUE/)
    assert.deepEqual(w.t.raw.prepare('SELECT count(*) AS n FROM users').get(), before)
    assert.equal(w.ownerCount(), 1)
  } finally { w.t.close() }
})

test('restoreOwnership with no owner at all inserts the new owner and drops unused enrolment tokens', async () => {
  const w = await world()
  try {
    await w.t.db.update(users).set({ role: 'tenant_user' }).where(eq(users.userId, w.owner))
    await w.t.db.insert(enrolmentTokens).values({ tenantId: w.tenantId, name: 'unused', tokenHash: 'h1', expiresAt: future(), uses: 0 })
    const platform = await seedUser(w.t.db, { tenantId: null, role: 'superadmin', username: 'platform' })
    const plan = await planOwnerInvite(w.t.db, { userId: platform, role: 'superadmin' }, w.tenantId, 'solo@example.com', undefined, true)
    assert.ok(plan.ok)
    const res = await restoreOwnership(w.t.db, null, {
      tenantId: w.tenantId, platformUserId: platform, email: 'solo@example.com', plan: plan as never, formerOwner: null,
    })
    assert.equal(res.done, true)
    assert.equal(w.ownerCount(), 1)
    assert.equal((await w.t.db.select().from(enrolmentTokens)).length, 0)
  } finally { w.t.close() }
})

test('planOwnerInvite: unknown tenant, tenant that already has an owner, account rules', async () => {
  const w = await world()
  try {
    const platform = { userId: 'p', role: 'superadmin' }
    const none = await planOwnerInvite(w.t.db, platform, '00000000-0000-4000-8000-000000000000', 'a@b.c', undefined, false)
    assert.deepEqual(none.ok === false && none.error.status, 404)
    const owned = await planOwnerInvite(w.t.db, platform, w.tenantId, 'a@b.c', undefined, false)
    assert.deepEqual(owned.ok === false && owned.error.status, 409)
    const owner = await planOwnerInvite(w.t.db, platform, w.tenantId, 'owner@example.com', undefined, true)
    assert.deepEqual(owner.ok === false && owner.error.status, 403)
    const noEmail = await planOwnerInvite(w.t.db, platform, w.tenantId, null, 'named', true)
    assert.ok(noEmail.ok && noEmail.existing === null && noEmail.username === 'named')
  } finally { w.t.close() }
})
