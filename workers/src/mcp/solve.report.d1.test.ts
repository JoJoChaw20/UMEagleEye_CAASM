// report_fix_step_result: evidence only, idempotent, tenant scoped, never touches the advisory.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { TOOLS, runTool, type ToolContext, type ToolUser } from './tools'
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { advisories, auditLogs, playbookRunsD1, playbookRunStepsD1, tenants } from '../db/schema.d1'
import { PRESETS } from '../lib/actions'

const NAME = 'report_fix_step_result'
const tool = TOOLS.find(t => t.name === NAME)!
const preset = (k: string) => PRESETS.find(p => p.key === k)!.actions

const steps = [
  { id: 's1', text: 'Block 8080', kind: 'auto', risk: 'medium', action: { key: 'firewall.block_port', params: { port: 8080, protocol: 'tcp', direction: 'inbound' } } },
  { id: 's2', text: 'Stop sshd', kind: 'auto', risk: 'high', action: { key: 'service.stop_disable', params: { service: 'sshd' } } },
  { id: 's3', text: 'Read the notes', kind: 'manual', risk: 'low' },
]

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db, { name: 'Acme', slug: 'acme' })
  const otherId = await seedTenant(t.db, { name: 'Other', slug: 'other' })
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_user' } as never)
  const mk = async (tid: string) => {
    const assetId = await seedAsset(t.db, { tenantId: tid, hostname: 'h', endpointInventory: { os: { name: 'Ubuntu' } } } as never)
    const eventId = await seedEvent(t.db, { assetId })
    const [a] = await t.db.insert(advisories).values({
      eventId, summary: 'S', recommendedAction: 'r',
      content: { summary: 'S', why_now: null, steps, verify: 'v', rollback: null, confidence: 'high', sources: [], basis: 'b', version: 1 },
    } as never).returning({ id: advisories.advisoryId })
    return { assetId, advisoryId: a!.id }
  }
  const mine = await mk(tenantId)
  const mine2 = await mk(tenantId)
  const theirs = await mk(otherId)
  const on = (v: boolean, id = tenantId) => t.db.update(tenants).set({ solveEnabled: v }).where(eq(tenants.tenantId, id))
  const user = (actions: readonly string[] = preset('analyst')): ToolUser => ({ userId, role: 'tenant_user', tenantId, actions })
  const ctx = (u = user()): ToolContext => ({ db: t.db, env: testEnv(t), user: u, tenantId })
  const call = (args: Record<string, unknown>, c = ctx()) => runTool(c, tool, args) as Promise<Record<string, any>>
  const counts = async () => ({
    runs: (await t.db.select().from(playbookRunsD1)).length,
    steps: (await t.db.select().from(playbookRunStepsD1)).length,
    audits: (await t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'solve.fix_step_reported'))).length,
  })
  return { t, tenantId, otherId, userId, mine, mine2, theirs, on, user, ctx, call, counts }
}

test('first report creates the run, the step row and one audit row', async () => {
  const w = await world(); await w.on(true)
  try {
    const r = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done', note: 'ran fine' })
    assert.equal(r.error, undefined)
    assert.deepEqual({ ...r, run_id: 'x' }, { run_id: 'x', step_id: 's1', outcome: 'done', recorded: true })
    const [run] = await w.t.db.select().from(playbookRunsD1)
    assert.equal(run!.run_id, r.run_id)
    assert.equal(run!.playbook_id, 'mcp-fix'); assert.equal(run!.target_type, 'advisory'); assert.equal(run!.target_id, w.mine.advisoryId)
    assert.equal(run!.status, 'running'); assert.equal(run!.tenant_id, w.tenantId); assert.equal(run!.started_by, w.userId)
    assert.deepEqual((run!.steps_snapshot as any[]).map(s => s.id), ['s1', 's2', 's3'])
    const st = await w.t.db.select().from(playbookRunStepsD1)
    assert.equal(st.length, 1); assert.equal(st[0]!.step_index, 0); assert.equal(st[0]!.status, 'done')
    assert.equal((st[0]!.output as any).note, 'ran fine')
    const audits = await w.t.db.select().from(auditLogs).where(eq(auditLogs.actionType, 'solve.fix_step_reported'))
    assert.equal(audits.length, 1)
    assert.equal(audits[0]!.userId, w.userId); assert.equal(audits[0]!.tenantId, w.tenantId)
    assert.ok(!JSON.stringify(audits[0]).includes('ran fine'), 'note stays out of the audit row')
    assert.ok(JSON.stringify(audits[0]).includes('s1') && JSON.stringify(audits[0]).includes(w.mine.advisoryId))
  } finally { w.t.close() }
})

test('a second step reuses the run; the same report twice changes nothing', async () => {
  const w = await world(); await w.on(true)
  try {
    const a = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done' })
    const b = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's2', outcome: 'failed' })
    assert.equal(b.run_id, a.run_id); assert.equal(b.recorded, true)
    const before = await w.counts()
    const snapRuns = JSON.stringify(await w.t.db.select().from(playbookRunsD1))
    const snapSteps = JSON.stringify(await w.t.db.select().from(playbookRunStepsD1))
    const again = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done', run_id: a.run_id })
    assert.deepEqual(again, { run_id: a.run_id, step_id: 's1', outcome: 'done', recorded: false })
    const noRun = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's2', outcome: 'failed' })
    assert.equal(noRun.recorded, false); assert.equal(noRun.run_id, a.run_id)
    assert.deepEqual(await w.counts(), before)
    assert.equal(JSON.stringify(await w.t.db.select().from(playbookRunsD1)), snapRuns)
    assert.equal(JSON.stringify(await w.t.db.select().from(playbookRunStepsD1)), snapSteps)
  } finally { w.t.close() }
})

test('a different outcome for a recorded step: first report wins', async () => {
  const w = await world(); await w.on(true)
  try {
    await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done' })
    const before = await w.counts()
    const r = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'failed', note: 'later' })
    assert.equal(r.recorded, false); assert.equal(r.outcome, 'done')
    assert.deepEqual(await w.counts(), before)
    const [st] = await w.t.db.select().from(playbookRunStepsD1)
    assert.equal(st!.status, 'done'); assert.equal((st!.output as any).note, undefined)
  } finally { w.t.close() }
})

test('a step_id not in the current plan is refused and nothing is written', async () => {
  const w = await world(); await w.on(true)
  try {
    const r = await w.call({ advisory_id: w.mine.advisoryId, step_id: 'nope', outcome: 'done' })
    assert.ok(r.error && r.recorded === undefined)
    assert.deepEqual(await w.counts(), { runs: 0, steps: 0, audits: 0 })
  } finally { w.t.close() }
})

test('a run_id of another advisory or another tenant is refused as not found', async () => {
  const w = await world(); await w.on(true); await w.on(true, w.otherId)
  try {
    const own = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done' })
    const before = await w.counts()
    const wrongAdvisory = await w.call({ advisory_id: w.mine2.advisoryId, step_id: 's1', outcome: 'done', run_id: own.run_id })
    const missing = await w.call({ advisory_id: w.mine2.advisoryId, step_id: 's1', outcome: 'done', run_id: '00000000-0000-4000-8000-000000000000' })
    assert.equal(wrongAdvisory.error, 'Run not found'); assert.deepEqual(wrongAdvisory, missing)
    // a run of another tenant, planted directly
    const other = await w.t.db.insert(playbookRunsD1).values({
      tenant_id: w.otherId, playbook_id: 'mcp-fix', playbook_name: 'x', target_type: 'advisory', target_id: w.theirs.advisoryId,
      steps_snapshot: [{ id: 's1' }], status: 'running',
    } as never).returning({ id: playbookRunsD1.run_id })
    const cross = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done', run_id: other[0]!.id })
    assert.deepEqual(cross, wrongAdvisory)
    assert.deepEqual({ ...(await w.counts()), runs: before.runs }, before)
    assert.equal((await w.t.db.select().from(playbookRunStepsD1)).length, before.steps)
  } finally { w.t.close() }
})

test('a finished or cancelled run is refused with a reason, nothing written', async () => {
  const w = await world(); await w.on(true)
  try {
    const own = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done' })
    await w.t.db.update(playbookRunsD1).set({ status: 'cancelled' }).where(eq(playbookRunsD1.run_id, own.run_id))
    const before = await w.counts()
    const r = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's2', outcome: 'done', run_id: own.run_id })
    assert.match(r.error, /finished|cancelled/i)
    assert.deepEqual(await w.counts(), before)
  } finally { w.t.close() }
})

test('all steps reported: run awaiting_detection, advisory untouched', async () => {
  const w = await world(); await w.on(true)
  try {
    const adv = async () => JSON.stringify((await w.t.db.select().from(advisories).where(eq(advisories.advisoryId, w.mine.advisoryId)))[0])
    const before = await adv()
    await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done' })
    await w.call({ advisory_id: w.mine.advisoryId, step_id: 's2', outcome: 'skipped' })
    assert.equal((await w.t.db.select().from(playbookRunsD1))[0]!.status, 'running')
    await w.call({ advisory_id: w.mine.advisoryId, step_id: 's3', outcome: 'failed' })
    const [run] = await w.t.db.select().from(playbookRunsD1)
    assert.equal(run!.status, 'awaiting_detection')
    assert.equal(await adv(), before)
    const [a] = await w.t.db.select().from(advisories).where(eq(advisories.advisoryId, w.mine.advisoryId))
    assert.equal(a!.status, 'open')
    // a repeat after awaiting_detection reuses the run and records nothing
    const again = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's3', outcome: 'failed' })
    assert.equal(again.recorded, false); assert.equal(again.run_id, run!.run_id)
    assert.equal((await w.t.db.select().from(playbookRunsD1)).length, 1)
  } finally { w.t.close() }
})

test('switch off, missing permission and a bad note write nothing', async () => {
  const w = await world()
  try {
    const args = { advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done' }
    assert.match((await w.call(args)).error, /Solve is off/)
    await w.on(true)
    assert.ok((await w.call(args, w.ctx(w.user(preset('viewer'))))).error)
    const long = await w.call({ ...args, note: 'x'.repeat(301) })
    assert.equal(long.error, 'Invalid arguments')
    assert.equal((await w.call({ ...args, outcome: 'maybe' })).error, 'Invalid arguments')
    assert.deepEqual(await w.counts(), { runs: 0, steps: 0, audits: 0 })
    assert.equal((await w.call({ ...args, note: 'x'.repeat(300) })).recorded, true)
    const [st] = await w.t.db.select().from(playbookRunStepsD1)
    assert.equal((st!.output as any).note.length, 300)
  } finally { w.t.close() }
})

test('the Solve switch turned off later stops reports', async () => {
  const w = await world(); await w.on(true)
  try {
    await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done' })
    await w.on(false)
    const before = await w.counts()
    assert.match((await w.call({ advisory_id: w.mine.advisoryId, step_id: 's2', outcome: 'done' })).error, /Solve is off/)
    assert.deepEqual(await w.counts(), before)
  } finally { w.t.close() }
})

test('after a switch-off and on, a run awaiting detection was cancelled and a new report records', async () => {
  const w = await world(); await w.on(true)
  try {
    const first = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done' })
    await w.call({ advisory_id: w.mine.advisoryId, step_id: 's2', outcome: 'done' })
    await w.call({ advisory_id: w.mine.advisoryId, step_id: 's3', outcome: 'done' })
    assert.equal((await w.t.db.select().from(playbookRunsD1))[0]!.status, 'awaiting_detection')
    // what the switch-off does (routes/tenants.ts), then switch back on
    await w.t.db.update(playbookRunsD1).set({ status: 'cancelled' }).where(eq(playbookRunsD1.run_id, first.run_id))
    await w.on(false); await w.on(true)
    const r = await w.call({ advisory_id: w.mine.advisoryId, step_id: 's1', outcome: 'done' })
    assert.equal(r.recorded, true); assert.notEqual(r.run_id, first.run_id)
  } finally { w.t.close() }
})
