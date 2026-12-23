// How a Solve run is shown: step state, what Run may do, and what is reported to the Worker.
// Pure helpers; the panel holds the state.

export const MAX_NOTE = 300
export const UNCONFIRMED_TEXT = 'We could not confirm this step. Check the device, then report it as done or failed.'
export const ALREADY_GRANTED_TEXT = 'This step already has a grant. Report it as done, failed or skipped, or cancel the run.'

/** Reported result, else what this browser session knows, else pending (local) or manual. */
export function stepState(step, session = {}) {
  if (step.result) return step.result
  if (session[step.step_id]) return session[step.step_id]
  return step.local ? 'pending' : 'manual'
}

export const hasLocalStep = (steps) => Array.isArray(steps) && steps.some((s) => s?.kind === 'auto')

const REPORTED = ['done', 'failed', 'skipped']

/** Run is allowed: connected, nothing running, no failed or unconfirmed step, and a ticked local step is waiting. */
export function canRun({ connected, steps, ticked = {}, busy = false, runStatus = 'running', session = {} }) {
  if (!connected || busy || runStatus !== 'running' || !Array.isArray(steps)) return false
  if (steps.some((s) => s.result === 'failed')) return false
  if (steps.some((s) => session[s.step_id] === 'unconfirmed' && !s.result)) return false
  return steps.some((s) => s.local && !s.result && ticked[s.step_id])
}

/**
 * What Run does, in snapshot order, for the steps with no result yet, up to the last ticked step: an
 * unticked step before it is reported skipped (the Worker only grants the first step without a result), a
 * ticked local step runs, and a ticked manual step stops the list so the user can report it. Steps after
 * the last ticked step are left alone.
 */
export function runPlan(steps, ticked = {}) {
  const open = steps.filter((s) => !REPORTED.includes(s.result))
  let last = -1
  open.forEach((s, i) => { if (ticked[s.step_id]) last = i })
  const plan = []
  for (const s of open.slice(0, last + 1)) {
    if (!ticked[s.step_id]) plan.push({ step_id: s.step_id, action: 'skip' })
    else if (s.local) plan.push({ step_id: s.step_id, action: 'run' })
    else { plan.push({ step_id: s.step_id, action: 'wait' }); break }
  }
  return plan
}

/** Resume needs a fresh connection (the device restarted, so the old token is gone). */
export const canResume = ({ connected, runStatus, busy }) => !!connected && !busy && runStatus === 'awaiting_reconnect'

/** The run loop goes on only while the Worker says the run is running. */
export const keepGoing = (runStatus) => !runStatus || runStatus === 'running'

/** The local outcome is known but the Worker did not record it. */
export const reportLostText = (outcome) =>
  `The step finished (${outcome}) but EagleEye did not record it. Report it as ${outcome}.`

export const runHasLocal = (steps) => Array.isArray(steps) && steps.some((s) => s?.local === true)

export const needsConfirm = (step) => step.risk === 'high'
export const confirmOk = (step, typed) => String(typed ?? '').trim() === step.action_key

/** What the Worker is told after the local server answers. A refusal is reported as failed, with its reason. */
export function reportFor(local) {
  if (local.status === 'done') return { outcome: 'done' }
  if (local.status === 'failed') return { outcome: 'failed' }
  return { outcome: 'failed', note: String(local.detail || 'refused').slice(0, MAX_NOTE) }
}

/**
 * The outcomes the panel offers for the next step without a result. A manual step: done or skipped. A local step
 * that has a grant: done, failed or skipped. One whose run was not confirmed: done or failed (it may have run). A
 * pending local step with no grant can only be skipped (the server needs no grant for that), so a run whose last
 * step is left unticked can still reach awaiting detection. A step running now: nothing.
 */
export function reportChoices(step, sess) {
  if (!step) return []
  if (!step.local) return ['done', 'skipped']
  if (sess === 'granted') return ['done', 'failed', 'skipped']
  if (sess === 'unconfirmed') return ['done', 'failed']
  if (!sess) return ['skipped']
  return []
}

/** Short hostname before the first dot, lower case: the same rule as the local tool's own check. */
const shortHost = (h) => String(h ?? '').trim().toLowerCase().split('.')[0]

/** The connected local tool runs on the run's target device. Unknown on either side counts as not the same. */
export function sameDevice(localHostname, targetHostname) {
  const a = shortHost(localHostname)
  return a !== '' && a === shortHost(targetHostname)
}
export const notYourDeviceText = (target) => `This is not your device: the fix is for ${target}.`

/**
 * What a check step saw on this device (port listening or not, service state), shown in this browser only. The
 * Worker is told the outcome alone (reportFor), never this text.
 */
export function checkSeen(step, local) {
  if (!String(step?.action_key ?? '').startsWith('check.') || local?.status !== 'done') return ''
  const d = String(local.detail ?? '').trim()
  return d ? `Seen on this device: ${d}` : ''
}

/** The grant answers the panel handles by name. */
export function grantProblem(status, detail) {
  if (status !== 409) return 'other'
  const d = String(detail ?? '')
  if (/resume after reconnecting/i.test(d)) return 'resume'
  if (/grant was already issued/i.test(d)) return 'already_granted'
  if (/plan changed/i.test(d)) return 'plan_changed'
  return 'other'
}

/** probe: 'ok' | 'unavailable' (503, or Solve off) | 'unknown' (not asked yet, or the call failed). */
export function panelHidden({ canUpdate, probe, hasLocal = true }) {
  return !canUpdate || probe !== 'ok' || !hasLocal
}

export function rollbackNote(step) {
  if (!step.local) return ''
  if (step.rollback) return step.rollback
  return String(step.action_key || '').startsWith('check.') ? '' : 'No rollback: this cannot be undone automatically.'
}

export function headline(runStatus) {
  if (runStatus === 'awaiting_detection') return 'Fix applied, awaiting detection'
  if (runStatus === 'awaiting_reconnect') return 'The device is restarting. Reconnect your local tool, then resume.'
  return ''
}

const PUBLIC_PEM = /^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----$/
/**
 * The grant public key from GET /solve/public-key, ready to save as grant-public.pem; '' when the answer holds no
 * public key PEM (so the panel never offers to copy anything else, such as a private key).
 */
export function publicKeyPem(data) {
  const pem = typeof data?.public_key_pem === 'string' ? data.public_key_pem.trim() : ''
  return PUBLIC_PEM.test(pem) ? `${pem}\n` : ''
}
