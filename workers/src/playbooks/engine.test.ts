import { test } from 'node:test'
import assert from 'node:assert/strict'
import { PgDialect } from 'drizzle-orm/pg-core'
import type { SQL } from 'drizzle-orm'
import { approveGate, nudgeStalledRuns, runStep, type QueueLike } from './engine'
import { STEP_HANDLERS } from './steps'
import type { DB } from '../db/client'
import type { PlaybookStepMessage } from './types'

const R = '3fa85f64-5717-4562-b3fc-2c963f66afa6'
const T = '4fa85f64-5717-4562-b3fc-2c963f66afa6'

/** A database that answers each execute() with the next canned result and keeps the SQL text. */
function fakeDb(results: unknown[][]) {
  const seen: string[] = []
  const db = {
    execute: async (q: SQL) => { seen.push(new PgDialect().sqlToQuery(q).sql); return { rows: results.shift() ?? [] } },
  } as unknown as DB
  return { db, seen }
}
const failingQueue: QueueLike = { send: async () => { throw new Error('queue unavailable') } }
function recordingQueue() {
  const sent: { body: PlaybookStepMessage; opts?: { delaySeconds?: number } }[] = []
  return { sent, queue: { send: async (body: PlaybookStepMessage, opts?: { delaySeconds?: number }) => { sent.push({ body, opts }) } } as QueueLike }
}

test('runStep keeps a saved step when the next message cannot be queued', async () => {
  const { db } = fakeDb([
    [{ prior: 'pending' }],
    [{ run: { run_id: R, tenant_id: T, steps_snapshot: [{}, {}], status: 'running', current_step: 0 },
       steps: [{ run_id: R, step_index: 0, kind: 'recheck', status: 'running', output: {}, attempts: 1 }] }],
    [{ run_updated: 1 }],
  ])
  const handlers = { ...STEP_HANDLERS, recheck: async () => ({ kind: 'done' as const, output: {} }) }
  assert.equal(await runStep(db, failingQueue, { type: 'playbook_step', runId: R, stepIndex: 0 }, { handlers }), 'ran')
})

test('approveGate answers ok once the gate is saved, even if the next step cannot be queued', async () => {
  const { db } = fakeDb([[{ status: 'running', current_step: 4, audited: 1 }]])
  const r = await approveGate(db, failingQueue, { userId: R, role: 'tenant_user', tenantId: T }, R, 3)
  assert.deepEqual(r, { ok: true })
})

test('close_advisory resolves advisories only while the run is still running', async () => {
  const { db, seen } = fakeDb([[{ found: 1, still_detected: false, advisory_ids: null }]])
  await STEP_HANDLERS.close_advisory({
    db, now: Date.now(),
    run: { run_id: R, tenant_id: T, event_id: R } as never,
    step: {} as never, steps: [],
  })
  assert.match(seen[0], /UPDATE advisories[\s\S]*FROM playbook_runs[\s\S]*status = 'running'[\s\S]*RETURNING v\.advisory_id/)
})

test('nudgeStalledRuns re-sends the current step of a run stalled for 10 minutes', async () => {
  const { db, seen } = fakeDb([[{ run_id: R, step_index: 2 }]])
  const { queue, sent } = recordingQueue()
  assert.equal(await nudgeStalledRuns(db, queue, [R]), 1)
  assert.deepEqual(sent.map(s => s.body), [{ type: 'playbook_step', runId: R, stepIndex: 2 }])
  assert.match(seen[0], /interval '10 minutes'/)
  assert.match(seen[0], /r\.status = 'running'/)
  assert.match(seen[0], /s\.step_index = r\.current_step/)
})

test('nudgeStalledRuns does nothing without live runs', async () => {
  const { db, seen } = fakeDb([])
  const { queue, sent } = recordingQueue()
  assert.equal(await nudgeStalledRuns(db, queue, []), 0)
  assert.equal(seen.length, 0)
  assert.equal(sent.length, 0)
})
