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
import { handleQueue } from './consumer'

function msg(body: unknown) {
  const m = { body, attempts: 1, acked: 0, retried: 0, ack() { m.acked++ }, retry() { m.retried++ } }
  return m
}
const batchOf = (queue: string, ...messages: ReturnType<typeof msg>[]) => ({ queue, messages }) as unknown as MessageBatch<unknown>

test('a playbook step message on the playbook queue is handled once and acked, not retried', async () => {
  const t = testDb()
  try {
    const env = testEnv(t, { PLAYBOOK_QUEUE: { send: async () => {} } as never })
    const m = msg({ type: 'playbook_step', runId: UUID, stepIndex: 0 })
    await handleQueue(batchOf('playbook-queue-staging', m), env)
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
