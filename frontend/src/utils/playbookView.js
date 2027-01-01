// How a verification playbook run (workers/src/routes/playbooks.ts) is shown on the advisory:
// who may start one, the headline, the step that waits for approval, and each step's result text.

const LIVE = ['running', 'waiting_approval']
const JOB = { sbom: 'a software scan (SBOM)', active: 'an active scan', inventory: 'an inventory' }

const FIX = 'mcp-fix'
const FIX_OPEN = ['running', 'awaiting_detection']

/** An MCP fix run (an outside agent reporting fix steps): not a verification playbook, so it is shown apart. */
export const isFixRun = (run) => !!run && run.playbook_id === FIX

/** A verification playbook that is going: MCP fix runs never count, they must not hide "Verify fix" or drive polling. */
export function isLive(run) {
  return !!run && !isFixRun(run) && LIVE.includes(run.status)
}

/** The runs the verification panel shows (MCP fix runs left out). */
export const verificationRuns = (runs) => (runs || []).filter(r => !isFixRun(r))

/** One read-only line about the open MCP fix run, or '' when there is none. */
export function fixRunLine(runs) {
  const r = (runs || []).find(x => isFixRun(x) && FIX_OPEN.includes(x.status))
  if (!r) return ''
  const n = (r.steps || []).length
  const m = typeof r.steps_total === 'number' ? r.steps_total : null
  const count = m == null ? `${n}` : `${n} of ${m}`
  return `Fix steps reported: ${count} \u2014 ${r.status === 'awaiting_detection' ? 'awaiting detection' : 'in progress'}`
}

/** The panel is shown only when the server says verification playbooks can run (an old server omits the field). */
export const playbooksAvailable = (data) => data?.available === true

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
  if (run.status === 'awaiting_detection') return 'Waiting for the next scan to confirm the fix'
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

/** Labels for a fix check (Plan A, workers/src/playbooks/learn.ts): how it started and what its result taught. */
export function runBadges(run) {
  const out = []
  if (run?.auto_started) out.push('Started automatically')
  if (run?.status === 'completed' && run.outcome === 'still_detected') out.push("Fix didn't work")
  if (run?.resurfaced_at) out.push('Came back')
  return out
}

/** Who started the run: a person, or UMEagleEye itself after a scan no longer found the problem. */
export const runStarter = (run) => (run?.auto_started ? 'UMEagleEye (after a scan)' : run?.started_by_name || 'unknown')

/** The "How the fix checks are doing" rows (GET /playbooks/stats): playbooks that ran at least once. */
export function fixCheckRows(stats) {
  return (stats?.playbooks || []).filter(p => p.runs > 0).map(p => ({
    id: p.playbook_id,
    name: p.playbook_name,
    runs: p.runs,
    fixed: `${p.closed} (${Math.round((p.closed / p.runs) * 100)}%)`,
    stillThere: p.still_detected,
    cameBack: p.came_back,
    auto: p.auto_started,
    days: p.median_days_to_close == null ? '–' : `${p.median_days_to_close} ${p.median_days_to_close === 1 ? 'day' : 'days'}`,
  }))
}
