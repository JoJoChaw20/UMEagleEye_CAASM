// PUT /tenants/:id/solve: the per-tenant Solve switch (off by default, audited, off cancels open MCP fix runs).
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedLogin, seedTenant } from '../db/testing/seed'
import { auditLogs, playbookRunsD1, playbookRunStepsD1 } from '../db/schema.d1'
import { solveEnabled } from '../lib/solveSwitch'

const json = async (r: Response) => (await r.json()) as Record<string, any>

async function world() {
  const t = testDb()
  const env = testEnv(t)
  const tenantId = await seedTenant(t.db, { name: 'Acme', slug: 'acme' })
  const otherId = await seedTenant(t.db, { name: 'Other', slug: 'other' })
  const owner = await seedLogin(t.db, { tenantId, role: 'tenant_superadmin', username: 'owner' })
  const user = await seedLogin(t.db, { tenantId, role: 'tenant_user', username: 'plain', actions: [] })
  const stranger = await seedLogin(t.db, { tenantId: otherId, role: 'tenant_superadmin', username: 'stranger' })
  const ownerH = await authHeaders(env, { userId: owner.userId, role: 'tenant_superadmin', tenantId, username: 'owner' })
  const userH = await authHeaders(env, { userId: user.userId, role: 'tenant_user', tenantId, username: 'plain' })
  const strangerH = await authHeaders(env, { userId: stranger.userId, role: 'tenant_superadmin', tenantId: otherId, username: 'stranger' })
  const put = (h: Record<string, string>, enabled: unknown, id = tenantId) =>
    callApi(env, 'PUT', `/api/v1/tenants/${id}/solve`, { headers: h, body: { enabled } })
  const audits = () => t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'tenant.solve_enabled.set'))
  const run = (tid: string, playbook: string, status: string, target: string) =>
    t.db.insert(playbookRunsD1).values({ tenant_id: tid, playbook_id: playbook, playbook_name: playbook, target_type: 'asset', target_id: target, status }).returning({ id: playbookRunsD1.run_id })
  const statusOf = async (id: string) => (await t.db.select().from(playbookRunsD1).where(eq(playbookRunsD1.run_id, id)))[0]!
  return { t, env, tenantId, otherId, ownerH, userH, strangerH, put, audits, run, statusOf }
}

test('Solve is off by default', async () => {
  const w = await world()
  try {
    assert.equal(await solveEnabled(w.t.db, w.tenantId), false)
    assert.equal(await solveEnabled(w.t.db, '00000000-0000-4000-8000-000000000000'), false)
  } finally { w.t.close() }
})

test('admin turns it on and off; each change writes one audit row; same value is a no-op', async () => {
  const w = await world()
  try {
    let res = await w.put(w.ownerH, true)
    assert.equal(res.status, 200)
    assert.deepEqual(await json(res), { solve_enabled: true })
    assert.equal(await solveEnabled(w.t.db, w.tenantId), true)
    assert.equal((await w.audits()).length, 1)

    res = await w.put(w.ownerH, true)
    assert.deepEqual(await json(res), { solve_enabled: true })
    assert.equal((await w.audits()).length, 1)

    res = await w.put(w.ownerH, false)
    assert.deepEqual(await json(res), { solve_enabled: false })
    assert.equal(await solveEnabled(w.t.db, w.tenantId), false)
    const rows = await w.audits()
    assert.equal(rows.length, 2)
    assert.deepEqual(rows.map((r) => (r.newState as any).enabled), [true, false])
    assert.equal((await w.put(w.ownerH, false)).status, 200)
    assert.equal((await w.audits()).length, 2)
    assert.equal((await w.put(w.ownerH, 'yes')).status, 400)
  } finally { w.t.close() }
})

test('another tenant gets 404, a user without the action gets 403, nothing changes', async () => {
  const w = await world()
  try {
    assert.equal((await w.put(w.strangerH, true)).status, 404)
    assert.equal((await w.put(w.userH, true)).status, 403)
    assert.equal(await solveEnabled(w.t.db, w.tenantId), false)
    assert.equal((await w.audits()).length, 0)
  } finally { w.t.close() }
})

test('turning it off cancels the tenant\'s open mcp-fix runs only', async () => {
  const w = await world()
  try {
    await w.put(w.ownerH, true)
    const [mine] = await w.run(w.tenantId, 'mcp-fix', 'running', 'a1')
    await w.t.db.insert(playbookRunStepsD1).values([
      { run_id: mine!.id, step_index: 0, kind: 'x', name: 's0', status: 'running' },
      { run_id: mine!.id, step_index: 1, kind: 'x', name: 's1', status: 'pending' },
      { run_id: mine!.id, step_index: 2, kind: 'x', name: 's2', status: 'completed' },
    ])
    const [waiting] = await w.run(w.tenantId, 'mcp-fix', 'waiting_approval', 'a2')
    const [done] = await w.run(w.tenantId, 'mcp-fix', 'completed', 'a3')
    const [other] = await w.run(w.tenantId, 'verify-advisory', 'running', 'a4')
    const [theirs] = await w.run(w.otherId, 'mcp-fix', 'running', 'a5')
    const [awaiting] = await w.run(w.tenantId, 'mcp-fix', 'awaiting_detection', 'a6')
    const [otherAwaiting] = await w.run(w.otherId, 'mcp-fix', 'awaiting_detection', 'a7')
    const [rebooting] = await w.run(w.tenantId, 'mcp-fix', 'awaiting_reconnect', 'a8')
    assert.equal((await w.put(w.ownerH, false)).status, 200)
    for (const r of [mine, waiting, awaiting, rebooting]) {
      const row = await w.statusOf(r!.id)
      assert.equal(row.status, 'cancelled')
      assert.ok(row.completed_at)
    }
    const steps = await w.t.db.select().from(playbookRunStepsD1).where(eq(playbookRunStepsD1.run_id, mine!.id))
    assert.deepEqual(steps.sort((a, b) => a.step_index - b.step_index).map((x) => x.status), ['skipped', 'skipped', 'completed'])
    assert.equal((await w.statusOf(done!.id)).status, 'completed')
    assert.equal((await w.statusOf(other!.id)).status, 'running')
    assert.equal((await w.statusOf(theirs!.id)).status, 'running')
    assert.equal((await w.statusOf(otherAwaiting!.id)).status, 'awaiting_detection')
    assert.equal((await w.t.db.select().from(playbookRunsD1).where(and(eq(playbookRunsD1.tenant_id, w.tenantId), eq(playbookRunsD1.status, 'cancelled')))).length, 4)
  } finally { w.t.close() }
})

test('a second turn-off leaves the cancelled run and the audit count unchanged', async () => {
  const w = await world()
  try {
    await w.put(w.ownerH, true)
    const [r] = await w.run(w.tenantId, 'mcp-fix', 'running', 'a1')
    await w.put(w.ownerH, false)
    const before = await w.statusOf(r!.id)
    assert.equal(before.status, 'cancelled')
    assert.equal((await w.audits()).length, 2)
    assert.deepEqual(await json(await w.put(w.ownerH, false)), { solve_enabled: false })
    const after = await w.statusOf(r!.id)
    assert.equal(after.status, 'cancelled')
    assert.equal(String(after.completed_at), String(before.completed_at))
    assert.equal(String(after.updated_at), String(before.updated_at))
    assert.equal((await w.audits()).length, 2)
  } finally { w.t.close() }
})
