// The playbook routes and the queue consumer on D1 (the engine itself is tested in playbooks/engine.test.ts).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { authHeaders, callApi, testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { advisories, playbookRunStepsD1, playbookRunsD1 } from '../db/schema.d1'
import { handlePlaybookBatch } from '../queues/playbooks'

const json = async (r: Response) => (await r.json()) as any

async function world() {
  const t = testDb()
  const sent: unknown[] = []
  const queue = { send: async (body: unknown) => { sent.push(body) } }
  const env = testEnv(t, { PLAYBOOK_QUEUE: queue as never })
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
  const headers = await authHeaders(env, { userId, role: 'tenant_superadmin', tenantId, username: 'boss' })
  const outsider = await seedUser(t.db, { tenantId: other, role: 'tenant_superadmin', username: 'outsider' })
  const outsiderHeaders = await authHeaders(env, { userId: outsider, role: 'tenant_superadmin', tenantId: other, username: 'outsider' })
  const sa = await seedUser(t.db, { tenantId: null, role: 'superadmin', username: 'root' })
  const saHeaders = await authHeaders(env, { userId: sa, role: 'superadmin', tenantId: null, username: 'root' })
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'web-01', ipAddress: '10.0.0.5', deviceType: 'server' })
  const eventId = await seedEvent(t.db, { assetId, eventType: 'cve_detected', details: { cve_id: 'CVE-2024-1' } })
  const [adv] = await t.db.insert(advisories).values({ eventId, summary: 's', recommendedAction: 'r' }).returning()
  const call = (method: string, path: string, body?: unknown, h = headers) => callApi(env, method, `/api/v1/playbooks${path}`, { headers: h, body })
  return { t, env, sent, tenantId, userId, headers, outsiderHeaders, saHeaders, advisoryId: adv!.advisoryId, call }
}

test('start, list, read, reject and cancel a run through the routes', async () => {
  const w = await world()
  const started = await w.call('POST', '/runs', { advisory_id: w.advisoryId, context: 'patched' })
  assert.equal(started.status, 201)
  const { run_id } = await json(started)
  assert.deepEqual(w.sent, [{ type: 'playbook_step', runId: run_id, stepIndex: 0 }])

  const dup = await w.call('POST', '/runs', { advisory_id: w.advisoryId })
  assert.equal(dup.status, 409)
  assert.equal((await json(dup)).run_id, run_id)

  const list = await json(await w.call('GET', `/runs?advisory_id=${w.advisoryId}`))
  assert.equal(list.runs.length, 1)
  const run = list.runs[0]
  assert.equal(run.run_id, run_id)
  assert.equal(run.status, 'running')
  assert.equal(run.advisory_id, w.advisoryId)
  assert.equal(run.started_by_name, 'boss')
  assert.match(run.started_at, /^\d{4}-\d\d-\d\dT[\d:.]+Z$/)
  assert.deepEqual(run.steps.map((s: any) => [s.index, s.kind, s.status]),
    [[0, 'recheck', 'pending'], [1, 'wait_for_scan', 'pending'], [2, 'check_still_detected', 'pending'], [3, 'approval', 'pending'], [4, 'close_advisory', 'pending']])
  assert.deepEqual(run.steps[0].output, {}, 'output is a JSON object, not text')
  assert.equal(run.steps[0].approval_by_name, null)

  // another company sees nothing; the platform superadmin sees every company's runs but cannot start one
  assert.equal((await json(await w.call('GET', '/runs', undefined, w.outsiderHeaders))).runs.length, 0)
  assert.equal((await w.call('GET', `/runs/${run_id}`, undefined, w.outsiderHeaders)).status, 404)
  assert.equal((await json(await w.call('GET', '/runs', undefined, w.saHeaders))).runs.length, 1)
  assert.equal((await w.call('POST', '/runs', { advisory_id: w.advisoryId }, w.saHeaders)).status, 403)
  assert.equal((await w.call('POST', '/runs', { advisory_id: w.advisoryId }, w.outsiderHeaders)).status, 404)
  assert.equal((await json(await w.call('GET', `/runs/${run_id}`))).run_id, run_id)

  // approve checks the gate before asking for a code
  assert.equal((await w.call('POST', `/runs/${run_id}/steps/3/approve`, {})).status, 409)
  assert.equal((await w.call('POST', '/runs/00000000-0000-4000-8000-000000000000/steps/3/approve', {})).status, 404)
  assert.equal((await w.call('POST', `/runs/${run_id}/steps/3/reject`, { reason: 'not fixed' })).status, 409)

  assert.equal((await w.call('POST', `/runs/${run_id}/cancel`)).status, 200)
  assert.equal((await json(await w.call('GET', `/runs/${run_id}`))).status, 'cancelled')
  assert.equal((await w.call('POST', `/runs/${run_id}/cancel`)).status, 409)
})

test("the run list returns a step's output JSON as an object", async () => {
  const w = await world()
  const { run_id } = await json(await w.call('POST', '/runs', { advisory_id: w.advisoryId }))
  await w.t.db.update(playbookRunStepsD1).set({ output: { scan_status: 'pending', checks: 2 } })
    .where(eq(playbookRunStepsD1.run_id, run_id))
  const [run] = (await json(await w.call('GET', '/runs'))).runs
  assert.deepEqual(run.steps[2].output, { scan_status: 'pending', checks: 2 })
})

test('handlePlaybookBatch acks a bad message, runs a good one and retries one that throws', async () => {
  const w = await world()
  const { run_id } = await json(await w.call('POST', '/runs', { advisory_id: w.advisoryId }))
  const acked: string[] = []
  const retried: string[] = []
  const m = (id: string, body: unknown, attempts = 1) => ({ id, body, attempts, ack: () => acked.push(id), retry: () => retried.push(id) })
  await handlePlaybookBatch({ messages: [
    m('bad', { nope: true }),
    m('good', { type: 'playbook_step', runId: run_id, stepIndex: 0 }),
    m('unknown-run', { type: 'playbook_step', runId: '00000000-0000-4000-8000-000000000000', stepIndex: 0 }),
  ] } as never, w.env)
  assert.deepEqual(acked, ['bad', 'good', 'unknown-run'])
  assert.deepEqual(retried, [])
  const [step0] = await w.t.db.select().from(playbookRunStepsD1).where(eq(playbookRunStepsD1.run_id, run_id)).orderBy(playbookRunStepsD1.step_index)
  assert.equal(step0!.status, 'failed', 'no agent hosts the device, so the re-check fails with a reason')
  assert.equal((await w.t.db.select().from(playbookRunsD1).where(eq(playbookRunsD1.run_id, run_id)))[0]!.status, 'failed')

  const broken = testEnv(w.t, { PLAYBOOK_QUEUE: { send: async () => {} } as never })
  ;(broken as any).DB = { prepare: () => { throw new Error('d1 down') } }
  await handlePlaybookBatch({ messages: [m('boom', { type: 'playbook_step', runId: run_id, stepIndex: 0 })] } as never, broken)
  assert.deepEqual(retried, ['boom'])
})

test('the runs list says whether verification playbooks are available (a queue is bound)', async () => {
  const w = await world()
  assert.equal((await json(await w.call('GET', `/runs?advisory_id=${w.advisoryId}`))).available, true)
  const noQueueEnv = testEnv(w.t)
  const res = await callApi(noQueueEnv, 'GET', `/api/v1/playbooks/runs?advisory_id=${w.advisoryId}`, { headers: w.headers })
  assert.equal(res.status, 200)
  const body = await json(res)
  assert.equal(body.available, false)
  assert.deepEqual(body.runs, [])
})

test('the runs list carries the planned step total of a run', async () => {
  const w = await world()
  await w.call('POST', '/runs', { advisory_id: w.advisoryId })
  const list = await json(await w.call('GET', `/runs?advisory_id=${w.advisoryId}`))
  assert.equal(list.runs[0].steps_total, 5)
})

test('GET /stats: the caller\'s own scores; the platform superadmin totals; a bad window refused; runs show how they started', async () => {
  const w = await world()
  try {
    const started = await w.call('POST', '/runs', { advisory_id: w.advisoryId })
    const { run_id } = await json(started)
    await w.t.db.update(playbookRunsD1).set({ status: 'completed', outcome: 'closed', completed_at: new Date(), auto_started: 1, resurfaced_at: new Date() } as never).where(eq(playbookRunsD1.run_id, run_id))

    const mine = await json(await w.call('GET', '/stats?days=30'))
    assert.equal(mine.days, 30)
    const pkg = mine.playbooks.find((p: any) => p.playbook_id === 'verify-package-cve')
    assert.deepEqual([pkg.runs, pkg.closed, pkg.came_back, pkg.auto_started], [1, 1, 1, 1])
    const theirs = await json(await w.call('GET', '/stats', undefined, w.outsiderHeaders))
    assert.equal(theirs.days, 30, 'default window')
    assert.equal(theirs.playbooks.find((p: any) => p.playbook_id === 'verify-package-cve').runs, 0, 'another tenant sees none of it')
    const all = await json(await w.call('GET', '/stats?days=90', undefined, w.saHeaders))
    assert.equal(all.playbooks.find((p: any) => p.playbook_id === 'verify-package-cve').runs, 1)
    assert.equal((await w.call('GET', '/stats?days=7')).status, 400)

    const { runs } = await json(await w.call('GET', `/runs?advisory_id=${w.advisoryId}`))
    assert.equal(runs[0].auto_started, true)
    assert.ok(runs[0].resurfaced_at)
  } finally { w.t.close() }
})
