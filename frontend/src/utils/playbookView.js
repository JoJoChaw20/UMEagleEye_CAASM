// How a verification playbook run (workers/src/routes/playbooks.ts) is shown on the advisory:
// who may start one, the headline, the step that waits for approval, and each step's result text.

const LIVE = ['running', 'waiting_approval']
const JOB = { sbom: 'a software scan (SBOM)', active: 'an active scan', inventory: 'an inventory' }

export function isLive(run) {
  return !!run && LIVE.includes(run.status)
}

/** The engineer who may generate advisories verifies them; the Platform Superadmin never does. */
export function canStartPlaybook({ can, isPlatformSuperadmin, advisory, runs }) {
  if (isPlatformSuperadmin || !can('advisory.generate')) return false
  if (!advisory || advisory.status === 'resolved') return false
  return !(runs || []).some(isLive)
}

export function runHeadline(run) {
  if (run.status === 'completed') {
    if (run.outcome === 'closed') return 'Closed: the problem is gone and the advisory is resolved.'
    if (run.outcome === 'still_detected') return 'Still detected: nothing was closed.'
    if (run.outcome === 'nothing_to_close') return 'Verified: there was no open advisory left to close.'
    return 'Completed'
  }
  if (run.status === 'waiting_approval') return 'Waiting for your approval'
  if (run.status === 'running') return 'Running'
  if (run.status === 'failed') return `Failed: ${run.error || 'unknown reason'}`
  if (run.status === 'rejected') return `Rejected: ${run.error || 'no reason given'}`
  if (run.status === 'cancelled') return 'Cancelled'
  return run.status || ''
}

export function gateStep(run) {
  if (!run || run.status !== 'waiting_approval') return null
  return (run.steps || []).find(s => s.status === 'awaiting_approval') || null
}

export function stepTone(status) {
  if (status === 'done' || status === 'approved') return 'ok'
  if (status === 'running' || status === 'waiting' || status === 'awaiting_approval') return 'wait'
  if (status === 'failed' || status === 'rejected') return 'bad'
  return 'idle'
}

/** The step's result as plain text, from what the server recorded in its output. */
export function stepResult(step) {
  const o = step?.output || {}
  if (typeof o.message === 'string') return o.message
  if (typeof o.summary === 'string') return o.summary
  if (typeof o.closed === 'number' && o.closed > 0) return `Closed ${o.closed} advisor${o.closed === 1 ? 'y' : 'ies'}.`
  if (typeof o.job === 'string' && JOB[o.job]) {
    const where = typeof o.device === 'string' && o.device ? ` for ${o.device}` : ''
    return o.reused ? `Reused ${JOB[o.job]} already on its way${where}.` : `Queued ${JOB[o.job]}${where}.`
  }
  if (typeof o.scan_status === 'string') return `Scan ${o.scan_status} (checked ${o.checks ?? 0} times).`
  return ''
}
