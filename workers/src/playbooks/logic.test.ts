import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  MAX_ACTIVE_RUNS_PER_TENANT, RECHECK_UNSUPPORTED, detectionDecision, listRunsQuerySchema, pollDelaySeconds, recheckJobFor,
  rejectSchema, runLabel, scanWait, startRunSchema, transition,
} from './logic'
import { BUILTIN_PLAYBOOKS, findPlaybook, playbookForAlertType } from './builtins'

const UUID = '3fa85f64-5717-4562-b3fc-2c963f66afa6'

test('recheck job per alert type', () => {
  assert.equal(recheckJobFor('cve_detected'), 'sbom')
  assert.equal(recheckJobFor('os_patch_missing'), 'inventory')
  for (const t of ['port_opened', 'exposure', 'vulnerable_service']) assert.equal(recheckJobFor(t), 'active', t)
  for (const t of ['new_device', 'cti_match', 'config_change', 'new_package', 'port_closed']) assert.equal(recheckJobFor(t), null, t)
  assert.match(RECHECK_UNSUPPORTED, /not closed by a re-scan/)
})

test('poll backoff', () => {
  assert.deepEqual([1, 2, 3, 4, 9].map(pollDelaySeconds), [30, 60, 120, 300, 300])
})

test('scanWait decides done, wait or fail', () => {
  const base = { status: 'pending', failureReason: null, newerCompleted: false, waitedMs: 60_000, attempt: 1 }
  assert.deepEqual(scanWait({ ...base, status: 'completed' }), { kind: 'done' })
  assert.deepEqual(scanWait({ ...base, newerCompleted: true }), { kind: 'done' })
  assert.deepEqual(scanWait({ ...base, status: 'failed', failureReason: 'Nmap missing' }),
    { kind: 'fail', reason: 'The agent did not finish the re-check: Nmap missing.' })
  assert.deepEqual(scanWait({ ...base, status: 'cancelled' }),
    { kind: 'fail', reason: 'The agent did not finish the re-check: cancelled.' })
  assert.deepEqual(scanWait({ ...base, waitedMs: 7_200_000 }), {
    kind: 'fail',
    reason: 'The agent did not run the re-check within 2 hours. Check that it is online on the Agents page, then run the playbook again.',
  })
  assert.deepEqual(scanWait({ ...base, status: 'running', attempt: 2 }), { kind: 'wait', delaySeconds: 60 })
})

test('a completed newer scan wins over a cancelled job (the agent ran a full SBOM instead)', () => {
  assert.deepEqual(scanWait({ status: 'cancelled', failureReason: 'Replaced by a scheduled full SBOM run', newerCompleted: true, waitedMs: 1, attempt: 1 }), { kind: 'done' })
})

test('detectionDecision waits for alerts that close a little after the scan', () => {
  const now = Date.parse('2026-11-12T10:00:00Z')
  const ago = (s: number) => new Date(now - s * 1000).toISOString()
  assert.equal(detectionDecision({ open: false, scanCompletedAt: ago(60), now }), 'clear')
  assert.equal(detectionDecision({ open: true, scanCompletedAt: ago(60), now }), 'settle')
  assert.equal(detectionDecision({ open: true, scanCompletedAt: ago(181), now }), 'still_detected')
  assert.equal(detectionDecision({ open: true, scanCompletedAt: null, now }), 'still_detected')
})

test('transition moves the run on after each outcome', () => {
  assert.deepEqual(transition(5, 1, { kind: 'done', output: {} }), {
    step: { status: 'done', finished: true },
    run: { status: 'running', currentStep: 2, outcome: null, error: null, finished: false },
    enqueue: { stepIndex: 2, delaySeconds: 0 },
  })
  assert.deepEqual(transition(5, 4, { kind: 'done', output: {} }), {
    step: { status: 'done', finished: true },
    run: { status: 'completed', currentStep: 4, outcome: null, error: null, finished: true },
    enqueue: null,
  })
  assert.deepEqual(transition(5, 1, { kind: 'wait', delaySeconds: 90, output: {} }), {
    step: { status: 'waiting', finished: false },
    run: { status: 'running', currentStep: 1, outcome: null, error: null, finished: false },
    enqueue: { stepIndex: 1, delaySeconds: 90 },
  })
  assert.deepEqual(transition(5, 3, { kind: 'gate', output: {} }), {
    step: { status: 'awaiting_approval', finished: false },
    run: { status: 'waiting_approval', currentStep: 3, outcome: null, error: null, finished: false },
    enqueue: null,
  })
  assert.deepEqual(transition(5, 2, { kind: 'end', outcome: 'still_detected', output: {} }), {
    step: { status: 'done', finished: true },
    run: { status: 'completed', currentStep: 2, outcome: 'still_detected', error: null, finished: true },
    enqueue: null,
  })
  assert.deepEqual(transition(5, 0, { kind: 'fail', reason: 'x', output: {} }), {
    step: { status: 'failed', finished: true },
    run: { status: 'failed', currentStep: 0, outcome: null, error: 'x', finished: true },
    enqueue: null,
  })
})

test('run label', () => {
  assert.equal(runLabel(UUID), 'RUN-3FA85F64')
})

test('request schemas', () => {
  assert.equal(startRunSchema.safeParse({ advisory_id: 'not-a-uuid' }).success, false)
  assert.equal(startRunSchema.safeParse({ advisory_id: UUID }).success, true)
  assert.equal(startRunSchema.safeParse({ advisory_id: UUID, context: 'x'.repeat(1001) }).success, false)
  assert.equal(rejectSchema.safeParse({ reason: '  ' }).success, false)
  assert.equal(rejectSchema.safeParse({ reason: 'Owner says the port is still needed' }).success, true)
  assert.equal(listRunsQuerySchema.safeParse({ limit: '500' }).success, false)
  const empty = listRunsQuerySchema.safeParse({})
  assert.equal(empty.success, true)
  assert.equal(empty.success && empty.data.limit, 30)
})

test('one playbook per alert type', () => {
  assert.equal(playbookForAlertType('cve_detected')?.id, 'verify-package-cve')
  assert.equal(playbookForAlertType('port_opened')?.id, 'verify-port-closed')
  assert.equal(playbookForAlertType('exposure')?.id, 'verify-port-closed')
  assert.equal(playbookForAlertType('vulnerable_service')?.id, 'verify-port-closed')
  assert.equal(playbookForAlertType('os_patch_missing')?.id, 'verify-windows-patch')
  assert.equal(playbookForAlertType('new_device'), null)
  assert.equal(playbookForAlertType('cti_match'), null)
})

test('every built-in ends with approval then close_advisory, runs against advisories only', () => {
  assert.equal(BUILTIN_PLAYBOOKS.length, 3)
  for (const p of BUILTIN_PLAYBOOKS) {
    assert.deepEqual(p.steps.map(s => s.kind), ['recheck', 'wait_for_scan', 'check_still_detected', 'approval', 'close_advisory'])
    assert.deepEqual(p.targetTypes, ['advisory'])
    assert.equal(findPlaybook(p.id), p)
  }
  assert.equal(findPlaybook('verify-fix-close'), undefined)
  assert.equal(findPlaybook('nope'), undefined)
})

test('active runs per tenant are capped at 10', () => {
  assert.equal(MAX_ACTIVE_RUNS_PER_TENANT, 10)
})
