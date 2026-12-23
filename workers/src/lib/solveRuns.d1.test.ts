// solveRuns: the shared recorder (MCP tool and Solve panel) and the one-grant-per-step table.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { advisories, auditLogs, playbookRunsD1, playbookRunStepsD1, tenants } from '../db/schema.d1'
import { buildFixPlan } from './fixPlan'
import { grantFor, issueGrantRow, recordStepResult, startRun, type RunCtx } from './solveRuns'

const steps = [
  { id: 's1', text: 'Block 8080', kind: 'auto', risk: 'medium', action: { key: 'firewall.block_port', params: { port: 8080, protocol: 'tcp', direction: 'inbound' } } },
  { id: 's2', text: 'Read the notes', kind: 'manual', risk: 'low' },
]

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db, { name: 'Acme', slug: 'acme' })
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_user' } as never)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'h', endpointInventory: { os: { name: 'Ubuntu' } } } as never)
  const eventId = await seedEvent(t.db, { assetId })
  const content = { summary: 'S', why_now: null, steps, verify: 'v', rollback: null, confidence: 'high', sources: [], basis: 'b', version: 1 }
  const [a] = await t.db.insert(advisories).values({ eventId, summary: 'S', recommendedAction: 'r', content } as never).returning({ id: advisories.advisoryId })
  const planSteps = buildFixPlan(content as never, 'linux').steps
  const ctx: RunCtx = { tenantId, userId, advisoryId: a!.id, assetId, planSteps }
  return { t, ctx }
}

test('recordStepResult: first report wins, source goes into the audit JSON', async () => {
  const { t, ctx } = await world()
  try {
    const r = await recordStepResult(t.db, ctx, { stepId: 's1', outcome: 'done', source: 'local' }) as Record<string, unknown>
    assert.equal(r.recorded, true); assert.equal(r.outcome, 'done')
    const again = await recordStepResult(t.db, ctx, { stepId: 's1', outcome: 'failed', runId: r.run_id as string, source: 'mcp' }) as Record<string, unknown>
    assert.equal(again.recorded, false); assert.equal(again.outcome, 'done')
    const audits = await t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'solve.fix_step_reported'))
    assert.equal(audits.length, 1)
    const js = audits[0]!.newState as Record<string, unknown>
    assert.equal(js.source, 'local'); assert.equal(js.step_id, 's1'); assert.equal(js.outcome, 'done')
    const bad = await recordStepResult(t.db, ctx, { stepId: 'nope', outcome: 'done', source: 'mcp' })
    assert.deepEqual(bad, { error: 'That step is not in the current fix plan.' })
  } finally { t.close() }
})

test('recordStepResult: run goes to awaiting_detection when every step has a result', async () => {
  const { t, ctx } = await world()
  try {
    const r = await recordStepResult(t.db, ctx, { stepId: 's1', outcome: 'done', source: 'mcp' }) as { run_id: string }
    const [mid] = await t.db.select().from(playbookRunsD1)
    assert.equal(mid!.status, 'running')
    await recordStepResult(t.db, ctx, { stepId: 's2', outcome: 'skipped', runId: r.run_id, source: 'mcp' })
    const [end] = await t.db.select().from(playbookRunsD1)
    assert.equal(end!.status, 'awaiting_detection')
    assert.equal((await t.db.select().from(playbookRunStepsD1)).length, 2)
  } finally { t.close() }
})

test('startRun creates one running mcp-fix run and reuses it', async () => {
  const { t, ctx } = await world()
  try {
    const a = await startRun(t.db, ctx)
    const b = await startRun(t.db, ctx)
    assert.equal(a.run_id, b.run_id)
    const runs = await t.db.select().from(playbookRunsD1)
    assert.equal(runs.length, 1); assert.equal(runs[0]!.status, 'running'); assert.equal(runs[0]!.playbook_id, 'mcp-fix')
    const rec = await recordStepResult(t.db, ctx, { stepId: 's1', outcome: 'done', source: 'mcp' }) as { run_id: string }
    assert.equal(rec.run_id, a.run_id)
  } finally { t.close() }
})

test('issueGrantRow: second issue for the same (run, step) is refused; other step is fine', async () => {
  const { t, ctx } = await world()
  try {
    await t.db.update(tenants).set({ solveEnabled: true }).where(eq(tenants.tenantId, ctx.tenantId))
    const { run_id } = await startRun(t.db, ctx)
    const g = { runId: run_id, stepIndex: 0, nonce: 'n1', issuedAt: '2026-12-23T00:00:00.000Z', expiresAt: '2026-12-23T00:05:00.000Z' }
    assert.deepEqual(await issueGrantRow(t.db, g), { ok: true })
    assert.deepEqual(await issueGrantRow(t.db, { ...g, nonce: 'n2' }), { ok: false, reason: 'already_issued' })
    assert.deepEqual(await issueGrantRow(t.db, { ...g, stepIndex: 1, nonce: 'n3' }), { ok: true })
    const stored = await grantFor(t.db, run_id, 0)
    assert.deepEqual(stored, { run_id, step_index: 0, nonce: 'n1', issued_at: g.issuedAt, expires_at: g.expiresAt })
    assert.equal(await grantFor(t.db, run_id, 7), null)
  } finally { t.close() }
})

test('issueGrantRow stores only for a running run of a tenant with Solve on (no row otherwise)', async () => {
  const { t, ctx } = await world()
  try {
    const { run_id } = await startRun(t.db, ctx)
    const g = { runId: run_id, stepIndex: 0, nonce: 'n1', issuedAt: '2026-12-23T00:00:00.000Z', expiresAt: '2026-12-23T00:05:00.000Z' }
    assert.deepEqual(await issueGrantRow(t.db, g), { ok: false, reason: 'not_open' }, 'Solve is off for the tenant')
    await t.db.update(tenants).set({ solveEnabled: true }).where(eq(tenants.tenantId, ctx.tenantId))
    for (const status of ['awaiting_reconnect', 'awaiting_detection', 'cancelled']) {
      await t.db.update(playbookRunsD1).set({ status }).where(eq(playbookRunsD1.run_id, run_id))
      assert.deepEqual(await issueGrantRow(t.db, g), { ok: false, reason: 'not_open' }, status)
    }
    assert.equal(await grantFor(t.db, run_id, 0), null)
    await t.db.update(playbookRunsD1).set({ status: 'running' }).where(eq(playbookRunsD1.run_id, run_id))
    assert.deepEqual(await issueGrantRow(t.db, g), { ok: true })
  } finally { t.close() }
})

test('recordStepResult (local): a reboot step reported done flips the run to awaiting_reconnect in the same write', async () => {
  const rebootSteps = [{ ...steps[0]!, needs_reboot: true }, steps[1]!]
  const mk = async (source: 'local' | 'mcp', list = rebootSteps, outcome: 'done' | 'failed' = 'done') => {
    const { t, ctx } = await world()
    const planSteps = buildFixPlan({ summary: 'S', steps: list } as never, 'linux').steps
    const c = { ...ctx, planSteps }
    const { run_id } = await startRun(t.db, c)
    await recordStepResult(t.db, c, { stepId: list[0]!.id, outcome, runId: run_id, source })
    // read straight after the one call: no later statement of the route is involved
    const status = (await t.db.select().from(playbookRunsD1))[0]!.status
    t.close()
    return status
  }
  assert.equal(await mk('local'), 'awaiting_reconnect')
  assert.equal(await mk('local', rebootSteps, 'failed'), 'running', 'only a done reboot step waits')
  assert.equal(await mk('mcp'), 'running', 'the MCP tool has no reconnect flow')
  assert.equal(await mk('local', [{ ...steps[0]!, needs_reboot: true }]), 'awaiting_detection', 'R15: the last step goes to detection')
})
