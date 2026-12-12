// The ownership swap on D1 (lib/ownership.ts): no row lock, guarded batch, unique index as the backstop.
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedTenant, seedUser } from '../db/testing/seed'
import { users } from '../db/schema.d1'
import { eligibleTenantUser, stillOwner, swapStatements } from './ownership'

async function setup(extra = 2) {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const owner = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner' })
  const others: string[] = []
  for (let i = 0; i < extra; i++) others.push(await seedUser(t.db, { tenantId, role: 'tenant_user', username: `u${i}` }))
  return { t, tenantId, owner, others }
}

const owners = async (t: ReturnType<typeof testDb>, tenantId: string) =>
  t.raw.prepare("SELECT user_id FROM users WHERE tenant_id = ? AND role = 'tenant_superadmin'").all(tenantId) as { user_id: string }[]

async function swap(t: ReturnType<typeof testDb>, tenantId: string, from: string, to: string, after = { mode: 'stay' }) {
  const [demote, promote] = swapStatements(tenantId, from, to, after)
  const res = await t.db.batch([demote.build(t.db), promote.build(t.db)]) as unknown as unknown[][]
  return { demoted: res[0]!.length, promoted: res[1]!.length }
}

test('two concurrent ownership swaps leave exactly one owner', async () => {
  const { t, tenantId, owner, others } = await setup()
  try {
    const [a, b] = await Promise.all([
      swap(t, tenantId, owner, others[0]!),
      swap(t, tenantId, owner, others[1]!),
    ])
    const both = [a, b]
    assert.equal(both.filter((r) => r.demoted === 1 && r.promoted === 1).length, 1, 'exactly one swap went through')
    assert.equal(both.filter((r) => r.demoted === 0 && r.promoted === 0).length, 1, 'the other changed nothing')
    const rows = await owners(t, tenantId)
    assert.equal(rows.length, 1)
    assert.ok(others.includes(rows[0]!.user_id))
    const n = t.raw.prepare("SELECT count(*) AS n FROM users WHERE role='tenant_superadmin' AND tenant_id=?").get(tenantId) as { n: number }
    assert.equal(n.n, 1)
    // the former owner is a tenant user again
    const [former] = await t.db.select().from(users).where(eq(users.userId, owner))
    assert.equal(former!.role, 'tenant_user')
  } finally { t.close() }
})

test('the same swap twice at once: one owner, the second changes nothing', async () => {
  const { t, tenantId, owner, others } = await setup(1)
  try {
    const res = await Promise.all([swap(t, tenantId, owner, others[0]!), swap(t, tenantId, owner, others[0]!)])
    assert.equal(res.filter((r) => r.promoted === 1).length, 1)
    assert.deepEqual((await owners(t, tenantId)).map((r) => r.user_id), [others[0]])
  } finally { t.close() }
})

test('a recipient who is no longer eligible stops the whole swap (nothing demoted, nothing promoted)', async () => {
  const { t, tenantId, owner, others } = await setup(1)
  try {
    await t.db.update(users).set({ isActive: false }).where(eq(users.userId, others[0]!))
    assert.deepEqual(await swap(t, tenantId, owner, others[0]!), { demoted: 0, promoted: 0 })
    await t.db.update(users).set({ isActive: true, scheduledDeactivationAt: new Date(Date.now() - 1000) }).where(eq(users.userId, others[0]!))
    assert.deepEqual(await swap(t, tenantId, owner, others[0]!), { demoted: 0, promoted: 0 })
    assert.deepEqual((await owners(t, tenantId)).map((r) => r.user_id), [owner])
    // a future date does not block, and promote clears the recipient's own date
    await t.db.update(users).set({ scheduledDeactivationAt: new Date(Date.now() + 3_600_000) }).where(eq(users.userId, others[0]!))
    assert.deepEqual(await swap(t, tenantId, owner, others[0]!), { demoted: 1, promoted: 1 })
    const [now] = await t.db.select().from(users).where(eq(users.userId, others[0]!))
    assert.equal(now!.role, 'tenant_superadmin')
    assert.equal(now!.scheduledDeactivationAt, null)
  } finally { t.close() }
})

test('the swap is built without a row lock, and the guard fragments carry no Postgres casts', () => {
  const stmts = swapStatements('T', 'o', 'n', { mode: 'stay' })
  assert.deepEqual(stmts.map((s) => s.label), ['demote', 'promote'])
  const { db } = testDb()
  for (const s of stmts) {
    const q = (s.build(db) as { toSQL(): { sql: string } }).toSQL().sql
    assert.doesNotMatch(q, /for update/i)
    assert.doesNotMatch(q, /::uuid/)
    assert.doesNotMatch(q, /\bnow\(\)/)
  }
  for (const frag of [eligibleTenantUser('n', 'T'), stillOwner('o', 'T')]) {
    const q = db.select().from(users).where(frag).toSQL().sql
    assert.doesNotMatch(q, /::uuid|\bnow\(\)/)
  }
})

test('the unique index is the backstop: a second owner cannot be written', async () => {
  const { t, tenantId, others } = await setup(1)
  try {
    await assert.rejects(
      t.db.update(users).set({ role: 'tenant_superadmin' }).where(and(eq(users.userId, others[0]!), eq(users.tenantId, tenantId))),
      /UNIQUE constraint failed/,
    )
  } finally { t.close() }
})
