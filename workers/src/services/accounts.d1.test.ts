// Services behind sign-in and user administration on D1: audit, deactivation, MFA step, break-glass, user delete.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedLogin, seedTenant, seedUser } from '../db/testing/seed'
import { auditLogs, mfaRecoveryCodes, platformMfaResets, users } from '../db/schema.d1'
import { audit } from './audit'
import { flipIfDue } from './deactivation'
import { claimStep, mfaClearStatements } from './mfaStepUp'
import { applyDueBreakGlass, applyStatements } from './breakGlass'
import { ACCOUNT_CHANGED, deleteUserStatements } from './userDelete'

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

test('audit writes one row with JSON states and the caller address; a failure never throws', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const u = await seedUser(t.db, { tenantId, role: 'tenant_user' })
    const ctx = { req: { header: (n: string) => (n === 'cf-connecting-ip' ? '203.0.113.9' : undefined) } } as never
    await audit(t.db, ctx, { userId: u, tenantId, actionType: 'x.y', targetEntity: u, previousState: { a: 1 }, newState: { b: [1, 2] } })
    const [row] = await t.db.select().from(auditLogs)
    assert.deepEqual(row!.previousState, { a: 1 })
    assert.deepEqual(row!.newState, { b: [1, 2], ip: '203.0.113.9' })
    assert.match((t.raw.prepare('SELECT timestamp FROM audit_logs').get() as { timestamp: string }).timestamp, ISO)
    await audit(t.db, null, { userId: null, tenantId: null, actionType: 'plain' })
    await audit(t.db, null, { userId: '00000000-0000-4000-8000-000000000000', tenantId: null, actionType: 'bad-fk' })   // FK refuses; swallowed
    assert.equal((await t.db.select().from(auditLogs)).length, 2)
  } finally { t.close() }
})

test('flipIfDue switches off only an account whose scheduled time has come', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const due = await seedUser(t.db, { tenantId, role: 'tenant_user', scheduledDeactivationAt: new Date(Date.now() - 1000) })
    const later = await seedUser(t.db, { tenantId, role: 'tenant_user', scheduledDeactivationAt: new Date(Date.now() + 3_600_000) })
    const none = await seedUser(t.db, { tenantId, role: 'tenant_user' })
    for (const id of [due, later, none]) await flipIfDue(t.db, id)
    const active = async (id: string) => (await t.db.select().from(users).where(eq(users.userId, id)))[0]!.isActive
    assert.deepEqual([await active(due), await active(later), await active(none)], [false, true, true])
  } finally { t.close() }
})

test('claimStep records a step once; a replay or an older step is refused', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const u = await seedLogin(t.db, { tenantId, role: 'tenant_user' })
    assert.equal(await claimStep(t.db, u.userId, u.secret, 100, { lastLogin: new Date() }), true)
    assert.equal(await claimStep(t.db, u.userId, u.secret, 100), false)
    assert.equal(await claimStep(t.db, u.userId, u.secret, 99), false)
    assert.equal(await claimStep(t.db, u.userId, 'other-secret', 101), false)
    assert.equal(await claimStep(t.db, u.userId, u.secret, 101), true)
    assert.match((t.raw.prepare('SELECT last_login FROM users WHERE user_id = ?').get(u.userId) as { last_login: string }).last_login, ISO)
  } finally { t.close() }
})

test('mfaClearStatements with a guard that fails changes nothing', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const u = await seedLogin(t.db, { tenantId, role: 'tenant_user' })
    await t.db.insert(mfaRecoveryCodes).values({ userId: u.userId, codeHash: 'h' })
    const { sql } = await import('drizzle-orm')
    await t.db.batch([...mfaClearStatements(t.db, u.userId, sql`1 = 0`)])
    assert.equal((await t.db.select().from(users).where(eq(users.userId, u.userId)))[0]!.mfaEnabled, true)
    assert.equal((await t.db.select().from(mfaRecoveryCodes)).length, 1)
    await t.db.batch([...mfaClearStatements(t.db, u.userId)])
    assert.equal((await t.db.select().from(users).where(eq(users.userId, u.userId)))[0]!.mfaEnabled, false)
    assert.equal((await t.db.select().from(mfaRecoveryCodes)).length, 0)
  } finally { t.close() }
})

test('break-glass apply: only a confirmed, due reset, once; a cancel in between makes it match nothing', async () => {
  const t = testDb()
  try {
    const p = await seedLogin(t.db, { tenantId: null, role: 'superadmin' })
    const mk = async (over: Partial<typeof platformMfaResets.$inferInsert>) => (await t.db.insert(platformMfaResets).values({
      userId: p.userId, secretHash: crypto.randomUUID(), confirmHash: 'c', cancelHash: 'x', ...over,
    }).returning())[0]!
    await mk({ status: 'confirmed', effectiveAt: new Date(Date.now() + 3_600_000) })
    assert.equal(await applyDueBreakGlass(t.db, p.userId), false, 'hold not over')
    await t.db.delete(platformMfaResets)
    const r = await mk({ status: 'confirmed', effectiveAt: new Date(Date.now() - 1000) })
    // cancelled after the read: the batch matches nothing and clears nothing
    await t.db.update(platformMfaResets).set({ status: 'cancelled' }).where(eq(platformMfaResets.resetId, r.resetId))
    const [flip] = await t.db.batch([...applyStatements(t.db, p.userId, r.resetId)])
    assert.equal(flip.length, 0)
    assert.equal((await t.db.select().from(users).where(eq(users.userId, p.userId)))[0]!.mfaEnabled, true)
    await t.db.update(platformMfaResets).set({ status: 'confirmed' }).where(eq(platformMfaResets.resetId, r.resetId))
    assert.equal(await applyDueBreakGlass(t.db, p.userId), true)
    assert.equal(await applyDueBreakGlass(t.db, p.userId), false, 'applied once')
    assert.equal((await t.db.select().from(users).where(eq(users.userId, p.userId)))[0]!.mfaEnabled, false)
  } finally { t.close() }
})

test('deleteUserStatements deletes only a tenant_user of the tenant while the caller is still the owner', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const owner = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'o' })
    const u = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'victim' })
    await t.db.insert(auditLogs).values({ userId: u, tenantId, actionType: 'a' })
    const [, gone] = await t.db.batch([...deleteUserStatements(t.db, tenantId, u, 'victim', owner)])
    assert.equal(gone.length, 1)
    const log = (await t.db.select().from(auditLogs))[0]!
    assert.equal(log.userId, null)
    assert.equal(log.actorUsername, 'victim')
    const w = await seedUser(t.db, { tenantId, role: 'tenant_user', username: 'w' })
    const [, none] = await t.db.batch([...deleteUserStatements(t.db, tenantId, w, 'w', w)])   // caller is not the owner
    assert.equal(none.length, 0)
    assert.equal(ACCOUNT_CHANGED, 'This account changed. Reload and try again.')
  } finally { t.close() }
})
