import test from 'node:test'
import assert from 'node:assert/strict'
import { canStartPlaybook, gateStep, isLive, runHeadline, stepTone, stepResult } from './playbookView.js'

const can = (...keys) => (k) => keys.includes(k)
const open = { advisoryId: 'A', status: 'open' }

test('canStartPlaybook needs advisory.generate, a tenant user, an unresolved advisory and no live run', () => {
  assert.equal(canStartPlaybook({ can: can('advisory.generate'), isPlatformSuperadmin: false, advisory: open, runs: [] }), true)
  assert.equal(canStartPlaybook({ can: can('advisory.generate'), isPlatformSuperadmin: true, advisory: open, runs: [] }), false)
  assert.equal(canStartPlaybook({ can: can('advisory.view'), isPlatformSuperadmin: false, advisory: open, runs: [] }), false)
  assert.equal(canStartPlaybook({ can: can('advisory.generate'), isPlatformSuperadmin: false, advisory: { ...open, status: 'resolved' }, runs: [] }), false)
  for (const status of ['running', 'waiting_approval']) {
    assert.equal(canStartPlaybook({ can: can('advisory.generate'), isPlatformSuperadmin: false, advisory: open, runs: [{ status }] }), false, status)
  }
  assert.equal(canStartPlaybook({ can: can('advisory.generate'), isPlatformSuperadmin: false, advisory: open, runs: [{ status: 'completed', outcome: 'still_detected' }] }), true)
})

test('runHeadline says what happened in plain words', () => {
  assert.equal(runHeadline({ status: 'completed', outcome: 'closed' }), 'Closed: the problem is gone and the advisory is resolved.')
  assert.equal(runHeadline({ status: 'completed', outcome: 'still_detected' }), 'Still detected: nothing was closed.')
  assert.equal(runHeadline({ status: 'completed', outcome: 'nothing_to_close' }), 'Verified: there was no open advisory left to close.')
  assert.equal(runHeadline({ status: 'waiting_approval' }), 'Waiting for your approval')
  assert.equal(runHeadline({ status: 'running' }), 'Running')
  assert.equal(runHeadline({ status: 'failed', error: 'No agent' }), 'Failed: No agent')
  assert.equal(runHeadline({ status: 'rejected', error: 'Port still needed' }), 'Rejected: Port still needed')
  assert.equal(runHeadline({ status: 'cancelled' }), 'Cancelled')
})

test('gateStep is the step awaiting approval, only while the run waits', () => {
  const steps = [{ index: 2, status: 'done' }, { index: 3, status: 'awaiting_approval' }]
  assert.equal(gateStep({ status: 'waiting_approval', steps }).index, 3)
  assert.equal(gateStep({ status: 'running', steps }), null)
  assert.equal(gateStep({ status: 'waiting_approval', steps: [] }), null)
  assert.equal(gateStep(null), null)
})

test('isLive is true while running or waiting for approval', () => {
  assert.equal(isLive({ status: 'running' }), true)
  assert.equal(isLive({ status: 'waiting_approval' }), true)
  for (const status of ['completed', 'failed', 'rejected', 'cancelled']) assert.equal(isLive({ status }), false)
  assert.equal(isLive(null), false)
})

test('stepTone groups step statuses', () => {
  for (const s of ['done', 'approved']) assert.equal(stepTone(s), 'ok')
  for (const s of ['running', 'waiting', 'awaiting_approval']) assert.equal(stepTone(s), 'wait')
  for (const s of ['failed', 'rejected']) assert.equal(stepTone(s), 'bad')
  for (const s of ['pending', 'skipped', undefined]) assert.equal(stepTone(s), 'idle')
})

test('stepResult picks the step text the server wrote, as plain text', () => {
  assert.equal(stepResult({ output: { message: 'Still found' } }), 'Still found')
  assert.equal(stepResult({ output: { summary: 'Approving closes 1 open advisory of this alert.' } }), 'Approving closes 1 open advisory of this alert.')
  assert.equal(stepResult({ output: { closed: 2 } }), 'Closed 2 advisories.')
  assert.equal(stepResult({ output: { closed: 1 } }), 'Closed 1 advisory.')
  assert.equal(stepResult({ output: { job: 'sbom', reused: true, device: 'web-01' } }), 'Reused a software scan (SBOM) already on its way for web-01.')
  assert.equal(stepResult({ output: { job: 'active', reused: false, device: 'web-01' } }), 'Queued an active scan for web-01.')
  assert.equal(stepResult({ output: { job: 'inventory', reused: false } }), 'Queued an inventory.')
  assert.equal(stepResult({ output: { scan_status: 'pending', checks: 2 } }), 'Scan pending (checked 2 times).')
  assert.equal(stepResult({ output: {} }), '')
  assert.equal(stepResult({}), '')
})
