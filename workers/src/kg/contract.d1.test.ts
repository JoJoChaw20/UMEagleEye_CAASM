// The chat's get_contract (kg/contract.ts): the caller's own organisation's contract, as its Tenant Management page
// shows it; the extension request only to its Tenant Superadmin; the Platform Superadmin counts only.
import test from 'node:test'
import assert from 'node:assert/strict'
import { testDb } from '../db/testing/sqliteDb'
import { seedTenant, seedUser } from '../db/testing/seed'
import { contractRequests } from '../db/schema.d1'
import { addDays, malaysiaDate } from '../../../frontend/src/utils/tenantContract.js'
import { loadContract } from './contract'

test('a tenant member sees its own contract; the Tenant Superadmin also its extension request; the Platform Superadmin counts', async () => {
  const t = testDb()
  try {
    const today = malaysiaDate()
    const a = await seedTenant(t.db, { name: 'Alpha', contractStart: addDays(today, -300), contractEnd: addDays(today, 10) } as never)
    const b = await seedTenant(t.db, { name: 'Bravo', contractEnd: addDays(today, -40), isActive: false, suspensionReason: 'contract',
      deletionDueAt: new Date(Date.now() + 50 * 86_400_000), deletionRequestedBy: 'contract' } as never)
    await seedTenant(t.db, { name: 'Open' })
    const boss = await seedUser(t.db, { tenantId: a, role: 'tenant_superadmin', username: 'alpha-boss' })
    const staff = await seedUser(t.db, { tenantId: a, role: 'tenant_user', username: 'alpha-staff' })
    const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
    await t.db.insert(contractRequests).values({ tenantId: a, requestedBy: boss, requestedEnd: addDays(today, 375), currentEnd: addDays(today, 10), message: 'PO 123' })

    const mine = await loadContract(t.db, { userId: boss, role: 'tenant_superadmin', tenantId: a, actions: [] }) as Record<string, any>
    assert.equal(mine.organisation, 'Alpha')
    assert.equal(mine.last_day, addDays(today, 10))
    assert.equal(mine.first_day, addDays(today, -300))
    assert.equal(mine.stage, 'ending')
    assert.equal(mine.days_left, 10)
    assert.equal(mine.suspended_on_if_not_renewed, addDays(today, 40))
    assert.equal(mine.data_deleted_on_if_not_renewed, addDays(today, 100))
    assert.equal(mine.extension_request.status, 'open')
    assert.equal(mine.extension_request.requested_last_day, addDays(today, 375))
    assert.equal(mine.extension_request.message, undefined, 'its message is not repeated')
    assert.match(mine.where, /Users/)

    const staffView = await loadContract(t.db, { userId: staff, role: 'tenant_user', tenantId: a, actions: [] }) as Record<string, any>
    assert.equal(staffView.last_day, addDays(today, 10))
    assert.equal(staffView.extension_request, undefined, 'the extension request is the Tenant Superadmin\'s')
    assert.match(staffView.how_to_extend, /Tenant Superadmin/)

    const all = await loadContract(t.db, { userId: sa, role: 'superadmin', tenantId: null, actions: [] }) as Record<string, any>
    assert.equal(all.organisations, 3)
    assert.equal(all.by_stage.ending, 1)
    assert.equal(all.by_stage.suspended, 1)
    assert.equal(all.by_stage.open, 1)
    assert.equal(all.extension_requests_waiting, 1)
    assert.equal(all.deletions_planned, 1)
    assert.equal(JSON.stringify(all).includes('Alpha'), false, 'no organisation is named')
    void b

    // a decision that no longer matches the contract (the dates were changed since) is left out: it would read as a
    // contradiction; a waiting request, an approval that is the current last day and a recent decline stay
    const { eq } = await import('drizzle-orm')
    await t.db.update(contractRequests).set({ status: 'approved', approvedEnd: addDays(today, 200), decidedAt: new Date() }).where(eq(contractRequests.tenantId, a))
    assert.match((await loadContract(t.db, { userId: boss, role: 'tenant_superadmin', tenantId: a, actions: [] }) as any).extension_request, /^None is waiting; earlier requests were decided/, 'approved, but the last day is another')
    await t.db.update(contractRequests).set({ approvedEnd: addDays(today, 10) }).where(eq(contractRequests.tenantId, a))
    assert.equal((await loadContract(t.db, { userId: boss, role: 'tenant_superadmin', tenantId: a, actions: [] }) as any).extension_request.status, 'approved')
    await t.db.update(contractRequests).set({ status: 'declined', approvedEnd: null, decidedAt: new Date(Date.now() - 40 * 86_400_000) }).where(eq(contractRequests.tenantId, a))
    assert.match((await loadContract(t.db, { userId: boss, role: 'tenant_superadmin', tenantId: a, actions: [] }) as any).extension_request, /^None is waiting; earlier requests were decided/, 'a decline over 30 days old')

    const none = await loadContract(t.db, { userId: 'x', role: 'tenant_user', tenantId: null, actions: [] }) as Record<string, any>
    assert.ok(none.error)
  } finally { t.close() }
})

test('an organisation with no end date: nothing happens by itself', async () => {
  const t = testDb()
  try {
    const a = await seedTenant(t.db, { name: 'Open' })
    const u = await seedUser(t.db, { tenantId: a, role: 'tenant_superadmin', username: 'boss' })
    const r = await loadContract(t.db, { userId: u, role: 'tenant_superadmin', tenantId: a, actions: [] }) as Record<string, any>
    assert.equal(r.stage, 'open')
    assert.equal(r.last_day, null)
    assert.match(r.meaning, /nothing happens/i)
    assert.equal(r.extension_request, 'None has been made.', 'never asked: not the same as an older, hidden one')
  } finally { t.close() }
})
