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
