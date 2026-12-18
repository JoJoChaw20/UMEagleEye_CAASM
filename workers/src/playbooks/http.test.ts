import { test } from 'node:test'
import assert from 'node:assert/strict'
import { approveBodySchema, stepIndexParam, toRunView } from './http'

const UUID = '3fa85f64-5717-4562-b3fc-2c963f66afa6'

test('approve body takes an optional note, password and code', () => {
  assert.equal(approveBodySchema.safeParse({ code: '123456' }).success, true)
  assert.equal(approveBodySchema.safeParse({ password: 'pw', code: '123456', note: 'checked the SBOM' }).success, true)
  assert.equal(approveBodySchema.safeParse({ note: 'x'.repeat(501) }).success, false)
  assert.equal(approveBodySchema.safeParse({ code: 'x'.repeat(65) }).success, false)
})

test('step index must be a small whole number', () => {
  for (const bad of ['-1', 'abc', '99', '1.5', '']) assert.equal(stepIndexParam.safeParse(bad).success, false, bad)
  assert.equal(stepIndexParam.parse('3'), 3)
})

test('run view keeps what the timeline needs and drops internals', () => {
  const v = toRunView({
    run_id: UUID, tenant_id: 'T', context: 'secret note', steps_snapshot: [{ kind: 'recheck' }],
    playbook_id: 'verify-package-cve', playbook_name: 'Verify package CVE fix', target_id: 'ADV',
    status: 'waiting_approval', outcome: null, error: null, current_step: 3,
    started_by_name: 'alice', started_at: '2026-11-18T10:00:00Z', completed_at: null,
    steps: [{ run_id: UUID, step_index: 0, kind: 'recheck', name: 'Request a fresh software scan (SBOM)', status: 'done',
      output: { job: 'sbom' }, scan_id: 'S', attempts: 1, approval_by: 'U', approval_by_name: null, approval_at: null,
      approval_note: null, started_at: '2026-11-18T10:00:01Z', finished_at: '2026-11-18T10:00:02Z', updated_at: 'x' }],
  })
  assert.equal(v.label, 'RUN-3FA85F64')
  assert.equal(v.advisory_id, 'ADV')
  for (const k of ['tenant_id', 'context', 'steps_snapshot', 'target_id']) assert.equal(k in v, false, k)
  assert.deepEqual(Object.keys(v.steps[0]).sort(),
    ['approval_at', 'approval_by_name', 'approval_note', 'finished_at', 'index', 'kind', 'name', 'output', 'started_at', 'status'])
  assert.equal(v.steps[0].index, 0)
})

test('run view of a run with no step rows has an empty timeline', () => {
  const v = toRunView({ run_id: UUID, playbook_id: 'p', playbook_name: 'P', target_id: 'A', status: 'running', outcome: null,
    error: null, current_step: 0, started_by_name: null, started_at: 'x', completed_at: null, steps: null })
  assert.deepEqual(v.steps, [])
})
