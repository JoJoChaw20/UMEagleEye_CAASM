import test from 'node:test'
import assert from 'node:assert/strict'
import {
  stepState, hasLocalStep, canRun, runPlan, needsConfirm, confirmOk, reportFor, grantProblem,
  panelHidden, rollbackNote, headline, MAX_NOTE, canResume, keepGoing, reportLostText, runHasLocal,
} from './solveView.js'

const S = (id, o = {}) => ({ step_id: id, text: id, kind: 'auto', risk: 'low', rollback: 'x', reboot: false, action_key: 'pkg.upgrade', local: true, result: null, ...o })

test('stepState: a reported result wins, else the session state, else pending or manual', () => {
  assert.equal(stepState(S('a', { result: 'done' })), 'done')
  assert.equal(stepState(S('a', { result: 'failed' }), { a: 'running' }), 'failed')
  assert.equal(stepState(S('a'), { a: 'unconfirmed' }), 'unconfirmed')
  assert.equal(stepState(S('a')), 'pending')
  assert.equal(stepState(S('m', { local: false, kind: 'manual' })), 'manual')
})

test('hasLocalStep', () => {
  assert.equal(hasLocalStep([{ kind: 'manual' }, { kind: 'auto' }]), true)
  assert.equal(hasLocalStep([{ kind: 'manual' }]), false)
  assert.equal(hasLocalStep(null), false)
})

test('canRun needs a connection, a ticked runnable step, and no failure or open question', () => {
  const steps = [S('a'), S('b')]
  assert.equal(canRun({ connected: false, steps, ticked: { a: true } }), false)
  assert.equal(canRun({ connected: true, steps, ticked: {} }), false)
  assert.equal(canRun({ connected: true, steps, ticked: { a: true } }), true)
  assert.equal(canRun({ connected: true, steps, ticked: { a: true }, busy: true }), false)
  assert.equal(canRun({ connected: true, steps, ticked: { a: true }, runStatus: 'awaiting_reconnect' }), false)
  assert.equal(canRun({ connected: true, steps, ticked: { a: true }, runStatus: 'awaiting_detection' }), false)
})

test('canRun: a failed step blocks later ones; an unconfirmed step blocks until reported', () => {
  const failed = [S('a', { result: 'failed' }), S('b')]
  assert.equal(canRun({ connected: true, steps: failed, ticked: { b: true } }), false)
  assert.equal(canRun({ connected: true, steps: [S('a'), S('b')], ticked: { b: true }, session: { a: 'unconfirmed' } }), false)
})

test('canRun: only a ticked manual step left is not runnable', () => {
  assert.equal(canRun({ connected: true, steps: [S('m', { local: false, kind: 'manual' })], ticked: { m: true } }), false)
})

test('runPlan: unticked steps before a ticked one are skipped first, in order', () => {
  const steps = [S('a'), S('b'), S('c')]
  assert.deepEqual(runPlan(steps, { c: true }), [
    { step_id: 'a', action: 'skip' }, { step_id: 'b', action: 'skip' }, { step_id: 'c', action: 'run' },
  ])
})

test('runPlan: steps with a result are left out; nothing after the last ticked step is touched', () => {
  const steps = [S('a', { result: 'done' }), S('b'), S('c')]
  assert.deepEqual(runPlan(steps, { b: true }), [{ step_id: 'b', action: 'run' }])
})

test('runPlan: ticking step 1 of 4 leaves 2 to 4 alone', () => {
  const steps = [S('a'), S('b'), S('m', { local: false, kind: 'manual' }), S('d')]
  assert.deepEqual(runPlan(steps, { a: true }), [{ step_id: 'a', action: 'run' }])
})

test('runPlan: nothing ticked gives an empty plan', () => {
  assert.deepEqual(runPlan([S('a'), S('b')], {}), [])
})

test('canResume needs a fresh connection and an awaiting_reconnect run', () => {
  assert.equal(canResume({ connected: true, runStatus: 'awaiting_reconnect', busy: false }), true)
  assert.equal(canResume({ connected: false, runStatus: 'awaiting_reconnect', busy: false }), false)
  assert.equal(canResume({ connected: true, runStatus: 'running', busy: false }), false)
  assert.equal(canResume({ connected: true, runStatus: 'awaiting_reconnect', busy: true }), false)
})

test('keepGoing only while the run is running', () => {
  assert.equal(keepGoing('running'), true)
  assert.equal(keepGoing(undefined), true)
  assert.equal(keepGoing('awaiting_reconnect'), false)
  assert.equal(keepGoing('awaiting_detection'), false)
})

test('reportLostText keeps the known local outcome', () => {
  assert.match(reportLostText('done'), /finished \(done\).*did not record it.*as done/)
  assert.match(reportLostText('failed'), /Report it as failed/)
})

test('runHasLocal', () => {
  assert.equal(runHasLocal([{ local: false }, { local: true }]), true)
  assert.equal(runHasLocal([{ local: false }]), false)
  assert.equal(runHasLocal(undefined), false)
})

test('runPlan stops at a ticked manual step (the user reports it)', () => {
  const steps = [S('a'), S('m', { local: false, kind: 'manual' }), S('c')]
  assert.deepEqual(runPlan(steps, { a: true, m: true, c: true }), [
    { step_id: 'a', action: 'run' }, { step_id: 'm', action: 'wait' },
  ])
})

test('high risk needs the typed action name', () => {
  const hi = S('h', { risk: 'high', action_key: 'service.stop_disable' })
  assert.equal(needsConfirm(hi), true)
  assert.equal(needsConfirm(S('a')), false)
  assert.equal(confirmOk(hi, 'service.stop_disable'), true)
  assert.equal(confirmOk(hi, '  service.stop_disable '), true)
  assert.equal(confirmOk(hi, 'service.stop'), false)
  assert.equal(confirmOk(hi, ''), false)
})

test('reportFor maps the local result to what the Worker is told', () => {
  assert.deepEqual(reportFor({ status: 'done', detail: 'ok' }), { outcome: 'done' })
  assert.deepEqual(reportFor({ status: 'failed', detail: 'exit 1' }), { outcome: 'failed' })
  const long = 'x'.repeat(500)
  const r = reportFor({ status: 'refused', detail: long })
  assert.equal(r.outcome, 'failed')
  assert.equal(r.note.length, MAX_NOTE)
  assert.equal(reportFor({ status: 'refused', detail: undefined }).note, 'refused')
})

test('grantProblem names the 409 cases the panel treats specially', () => {
  assert.equal(grantProblem(409, 'resume after reconnecting your local tool'), 'resume')
  assert.equal(grantProblem(409, 'A grant was already issued for this step.'), 'already_granted')
  assert.equal(grantProblem(409, 'The fix plan changed since this run started. Cancel the run and start again.'), 'plan_changed')
  assert.equal(grantProblem(409, 'Steps go in order: report the earlier steps first.'), 'other')
  assert.equal(grantProblem(401, 'x'), 'other')
})

test('panelHidden for 503, Solve-off 403 and a missing permission', () => {
  assert.equal(panelHidden({ canUpdate: false, probe: 'ok' }), true)
  assert.equal(panelHidden({ canUpdate: true, probe: 'unavailable' }), true)
  assert.equal(panelHidden({ canUpdate: true, probe: 'ok', hasLocal: false }), true)
  assert.equal(panelHidden({ canUpdate: true, probe: 'ok', hasLocal: true }), false)
  assert.equal(panelHidden({ canUpdate: true, probe: 'unknown', hasLocal: true }), true)
})

test('rollbackNote marks a local step with no rollback, not a read-only check', () => {
  assert.match(rollbackNote(S('a', { rollback: null })), /no rollback/i)
  assert.equal(rollbackNote(S('a', { rollback: 'undo it' })), 'undo it')
  assert.equal(rollbackNote(S('c', { rollback: null, action_key: 'check.version' })), '')
})

test('headline', () => {
  assert.equal(headline('awaiting_detection'), 'Fix applied, awaiting detection')
  assert.match(headline('awaiting_reconnect'), /reconnect/i)
  assert.equal(headline('running'), '')
})

test('M1: reportChoices lets a pending local step with no grant be skipped, so the run can finish', async () => {
  const { reportChoices } = await import('./solveView.js')
  const local = S('s1')
  const manual = S('s2', { local: false, kind: 'manual', action_key: null })
  assert.deepEqual(reportChoices(local, undefined), ['skipped'])
  assert.deepEqual(reportChoices(local, 'granted'), ['done', 'failed', 'skipped'])
  assert.deepEqual(reportChoices(local, 'unconfirmed'), ['done', 'failed'])
  assert.deepEqual(reportChoices(local, 'running'), [])
  assert.deepEqual(reportChoices(manual, undefined), ['done', 'skipped'])
  assert.deepEqual(reportChoices(null, undefined), [])
})

test('M3: sameDevice compares short hostnames case-insensitively, like the local tool', async () => {
  const { sameDevice, notYourDeviceText } = await import('./solveView.js')
  assert.equal(sameDevice('ENG-LAPTOP', 'eng-laptop.corp.example'), true)
  assert.equal(sameDevice('eng-laptop.local', 'Eng-Laptop'), true)
  assert.equal(sameDevice('other-pc', 'eng-laptop'), false)
  assert.equal(sameDevice('', 'eng-laptop'), false)
  assert.equal(sameDevice('eng-laptop', ''), false)
  assert.equal(notYourDeviceText('eng-laptop'), 'This is not your device: the fix is for eng-laptop.')
})

test('I3: checkSeen shows what a check saw on this device (browser only, never reported)', async () => {
  const { checkSeen } = await import('./solveView.js')
  const chk = S('s1', { action_key: 'check.port' })
  assert.equal(checkSeen(chk, { status: 'done', detail: 'Not listening (exit 1).' }), 'Seen on this device: Not listening (exit 1).')
  assert.equal(checkSeen(chk, { status: 'done', detail: '' }), '')
  assert.equal(checkSeen(chk, { status: 'failed', detail: 'Timed out' }), '')
  assert.equal(checkSeen(S('s2', { action_key: 'pkg.upgrade' }), { status: 'done', detail: 'ok' }), '')
  // the Worker is told only the outcome for a check, never what it saw
  assert.deepEqual(reportFor({ status: 'done', detail: 'Not listening (exit 1).' }), { outcome: 'done' })
})

test('publicKeyPem: returns the PEM from the public-key answer, ending with one newline', async () => {
  const { publicKeyPem } = await import('./solveView.js')
  const pem = '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAabc=\n-----END PUBLIC KEY-----'
  assert.equal(publicKeyPem({ public_key_pem: pem }), `${pem}\n`)
  assert.equal(publicKeyPem({ public_key_pem: `\n  ${pem}\n\n` }), `${pem}\n`)
})

test('publicKeyPem: anything that is not a public key PEM gives an empty string', async () => {
  const { publicKeyPem } = await import('./solveView.js')
  assert.equal(publicKeyPem(undefined), '')
  assert.equal(publicKeyPem({}), '')
  assert.equal(publicKeyPem({ public_key_pem: null }), '')
  assert.equal(publicKeyPem({ public_key_pem: 'not a key' }), '')
  assert.equal(publicKeyPem({ public_key_pem: '-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----' }), '')
})
