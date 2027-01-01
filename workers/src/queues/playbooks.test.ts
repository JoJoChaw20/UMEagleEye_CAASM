import { test } from 'node:test'
import assert from 'node:assert/strict'
import { isPlaybookQueue, parseStepMessage } from './playbooks'

const UUID = '3fa85f64-5717-4562-b3fc-2c963f66afa6'

test('only the playbook queues are routed to the playbook consumer', () => {
  assert.equal(isPlaybookQueue('playbook-queue-staging'), true)
  assert.equal(isPlaybookQueue('playbook-queue'), true)
  assert.equal(isPlaybookQueue('advisory-queue-staging'), false)
  assert.equal(isPlaybookQueue('report-queue'), false)
  assert.equal(isPlaybookQueue(''), false)
})

test('a well-formed step message is accepted', () => {
  assert.deepEqual(parseStepMessage({ type: 'playbook_step', runId: UUID, stepIndex: 2 }),
    { type: 'playbook_step', runId: UUID, stepIndex: 2 })
})

test('malformed step messages are refused', () => {
  for (const body of [
    null, 'text', {},
    { type: 'playbook_step', stepIndex: 0 },
    { type: 'playbook_step', runId: 'abc', stepIndex: 0 },
    { type: 'playbook_step', runId: UUID, stepIndex: -1 },
    { type: 'playbook_step', runId: UUID, stepIndex: 1.5 },
    { type: 'playbook_step', runId: UUID, stepIndex: 50 },
    { type: 'advisory', runId: UUID, stepIndex: 0 },
  ]) assert.equal(parseStepMessage(body), null, JSON.stringify(body))
})

// The consumer entry point (queues/consumer.ts) routes by queue name; these use the D1 stand-in.
import { testDb } from '../db/testing/sqliteDb'
import { testEnv } from '../db/testing/appEnv'
import { seedAsset, seedEvent, seedTenant, seedUser } from '../db/testing/seed'
import { advisories, agents, playbookRunStepsD1 } from '../db/schema.d1'
import { and, eq } from 'drizzle-orm'
import { startRun } from '../playbooks/engine'
import { handleQueue } from './consumer'

function msg(body: unknown) {
  const m = { body, attempts: 1, acked: 0, retried: 0, ack() { m.acked++ }, retry() { m.retried++ } }
  return m
}
const batchOf = (queue: string, ...messages: ReturnType<typeof msg>[]) => ({ queue, messages }) as unknown as MessageBatch<unknown>

test('a playbook step message on the playbook queue runs its step once and is acked, not retried', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const userId = await seedUser(t.db, { tenantId, role: 'tenant_superadmin', username: 'boss' })
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'web-01', ipAddress: '10.0.0.5', deviceType: 'server' })
    const eventId = await seedEvent(t.db, { assetId, eventType: 'cve_detected', details: { cve_id: 'CVE-2024-1' } })
    const [adv] = await t.db.insert(advisories).values({ eventId, summary: 's', recommendedAction: 'r' }).returning()
    const sent: unknown[] = []
    const queue = { send: async (body: unknown) => { sent.push(body) } }
    const started = await startRun(t.db, queue, { userId, role: 'tenant_superadmin', tenantId }, { advisory_id: adv!.advisoryId })
    assert.equal(started.ok, true)
    const runId = (started as { runId: string }).runId
    const stepRow = async () => (await t.db.select().from(playbookRunStepsD1)
      .where(and(eq(playbookRunStepsD1.run_id, runId), eq(playbookRunStepsD1.step_index, 0))))[0]!
    assert.deepEqual([(await stepRow()).status, (await stepRow()).attempts], ['pending', 0])

    const env = testEnv(t, { PLAYBOOK_QUEUE: queue as never })
    const m = msg(sent[0])
    await handleQueue(batchOf('playbook-queue-staging', m), env)
    const after = await stepRow()
    assert.equal(after.attempts, 1, 'the step was claimed exactly once')
    assert.notEqual(after.status, 'pending')
    assert.deepEqual([m.acked, m.retried], [1, 0])
  } finally { t.close() }
})

test('a non-playbook message on the playbook queue is dropped, and a playbook message on another queue is not run as one', async () => {
  const t = testDb()
  try {
    const env = testEnv(t, { PLAYBOOK_QUEUE: { send: async () => {} } as never })
    const warns: string[] = []
    const orig = console.warn
    console.warn = (...a: unknown[]) => { warns.push(a.map(String).join(' ')) }
    const advisory = msg({ type: 'advisory', eventId: UUID })
    try { await handleQueue(batchOf('playbook-queue-staging', advisory), env) } finally { console.warn = orig }
    assert.deepEqual([advisory.acked, advisory.retried], [1, 0])
    assert.ok(warns.some((w) => w.includes('[playbook] dropped malformed message')))

    const step = msg({ type: 'playbook_step', runId: UUID, stepIndex: 0 })
    const logs: string[] = []
    const oe = console.error, ow = console.warn
    console.error = (...a: unknown[]) => { logs.push(a.map(String).join(' ')) }
    console.warn = (...a: unknown[]) => { logs.push(a.map(String).join(' ')) }
    try { await handleQueue(batchOf('advisory-queue-staging', step), env) } finally { console.error = oe; console.warn = ow }
    assert.ok(!logs.some((l) => l.includes('[playbook]')), logs.join('|'))
  } finally { t.close() }
})

test('a learn message names one tenant; anything else is refused', async () => {
  const { parseLearnMessage } = await import('./playbooks')
  assert.deepEqual(parseLearnMessage({ type: 'playbook_learn', tenantId: UUID }), { type: 'playbook_learn', tenantId: UUID })
  for (const body of [null, {}, { type: 'playbook_learn' }, { type: 'playbook_learn', tenantId: 'x' }, { type: 'playbook_learn', tenantId: UUID, extra: 1 }])
    assert.equal(parseLearnMessage(body), null, JSON.stringify(body))
})

test('a learn message on the playbook queue runs the learning sweep for its tenant and is acked', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const assetId = await seedAsset(t.db, { tenantId, hostname: 'web-02' })
    await t.db.insert(agents).values({ tenantId, name: 'agent-web-02', apiKeyHash: 'x', hostAssetId: assetId })   // so the device can be re-checked
    const eventId = await seedEvent(t.db, { assetId, eventType: 'cve_detected', status: 'resolved' as never, details: { cve_id: 'CVE-2024-2' } })
    await t.db.insert(advisories).values({ eventId, summary: 's', recommendedAction: 'r' })
    const sent: unknown[] = []
    const env = testEnv(t, { PLAYBOOK_QUEUE: { send: async (b: unknown) => { sent.push(b) } } as never })
    const m = msg({ type: 'playbook_learn', tenantId })
    await handleQueue(batchOf('playbook-queue-staging', m), env)
    assert.deepEqual([m.acked, m.retried], [1, 0])
    assert.equal(sent.length, 1, 'the automatic fix check queued its first step')
    assert.equal((sent[0] as { type: string }).type, 'playbook_step')
  } finally { t.close() }
})
