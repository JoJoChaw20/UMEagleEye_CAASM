/**
 * playbooks/logic.ts — the decisions of a playbook run that need no database: which scan decides
 * an alert, how long to wait for the agent, when an alert counts as still detected, and how a
 * step's outcome moves the run on. The engine (engine.ts) and the step handlers (steps.ts) only
 * carry these decisions out.
 */
import { z } from 'zod'
import type { RunStatus, StepOutcome, Transition } from './types'

/** The job that re-checks an alert: a software scan, an inventory, or an active scan of the device. */
export type RecheckJob = 'sbom' | 'inventory' | 'active'

const RECHECK_BY_TYPE: Record<string, RecheckJob> = {
  // CVE alerts follow the software list the agent reports (routes/sbom.ts closes them).
  cve_detected: 'sbom',
  // Missing Windows fixes come from the installed-updates list in the inventory (services/windowsPatch.ts).
  os_patch_missing: 'inventory',
  // Port, exposure and identified-service alerts follow the active scan of the device.
  port_opened: 'active',
  exposure: 'active',
  vulnerable_service: 'active',
}

export const RECHECK_UNSUPPORTED =
  'This alert type is not closed by a re-scan, so a playbook cannot verify it. Deal with it on the Alerts page.'

export function recheckJobFor(eventType: string): RecheckJob | null {
  return RECHECK_BY_TYPE[eventType] ?? null
}

/** Active runs (running or waiting for approval) one company may have at once, so agents are not flooded. */
export const MAX_ACTIVE_RUNS_PER_TENANT = 10

/** How long a wait step gives the agent, and the settle window after a scan (alerts close a little later). */
export const WAIT_LIMIT_MS = 7_200_000
export const SETTLE_MS = 180_000
export const SETTLE_DELAY_SECONDS = 60

/** Seconds before the next look at a queued job: 30, 60, 120, then every 300. */
export function pollDelaySeconds(attempt: number): number {
  if (attempt <= 1) return 30
  if (attempt === 2) return 60
  if (attempt === 3) return 120
  return 300
}

export type ScanWaitDecision = { kind: 'done' } | { kind: 'wait'; delaySeconds: number } | { kind: 'fail'; reason: string }

/** Has the re-check finished? A newer completed scan of the same kind for the device counts too. */
export function scanWait(i: { status: string; failureReason: string | null; newerCompleted: boolean; waitedMs: number; attempt: number }): ScanWaitDecision {
  if (i.status === 'completed' || i.newerCompleted) return { kind: 'done' }
  if (i.status === 'failed' || i.status === 'cancelled') {
    return { kind: 'fail', reason: `The agent did not finish the re-check: ${i.failureReason ?? i.status}.` }
  }
  if (i.waitedMs >= WAIT_LIMIT_MS) {
    return { kind: 'fail', reason: 'The agent did not run the re-check within 2 hours. Check that it is online on the Agents page, then run the playbook again.' }
  }
  return { kind: 'wait', delaySeconds: pollDelaySeconds(i.attempt) }
}

/**
 * After the scan: 'clear' when no alert for the problem is open; 'settle' while one is open but the
 * scan finished under SETTLE_MS ago (drift and service-CVE jobs close alerts after the upload);
 * otherwise 'still_detected'.
 */
export function detectionDecision(i: { open: boolean; scanCompletedAt: string | null; now: number }): 'clear' | 'settle' | 'still_detected' {
  if (!i.open) return 'clear'
  const done = i.scanCompletedAt ? Date.parse(i.scanCompletedAt) : NaN
  if (Number.isFinite(done) && i.now - done < SETTLE_MS) return 'settle'
  return 'still_detected'
}

/** The run's next state after step `index` (of `stepCount`) returned `o`. */
export function transition(stepCount: number, index: number, o: StepOutcome): Transition {
  const run = (status: RunStatus, extra: Partial<Transition['run']> = {}): Transition['run'] =>
    ({ status, currentStep: index, outcome: null, error: null, finished: false, ...extra })
  switch (o.kind) {
    case 'done': {
      const last = index + 1 >= stepCount
      return last
        ? { step: { status: 'done', finished: true }, run: run('completed', { finished: true }), enqueue: null }
        : { step: { status: 'done', finished: true }, run: run('running', { currentStep: index + 1 }), enqueue: { stepIndex: index + 1, delaySeconds: 0 } }
    }
    case 'wait':
      return { step: { status: 'waiting', finished: false }, run: run('running'), enqueue: { stepIndex: index, delaySeconds: o.delaySeconds } }
    case 'gate':
      return { step: { status: 'awaiting_approval', finished: false }, run: run('waiting_approval'), enqueue: null }
    case 'end':
      return { step: { status: 'done', finished: true }, run: run('completed', { outcome: o.outcome, finished: true }), enqueue: null }
    case 'fail':
      return { step: { status: 'failed', finished: true }, run: run('failed', { error: o.reason, finished: true }), enqueue: null }
  }
}

/** RUN-3FA85F64: how a run is named on screen and in notifications. */
export function runLabel(runId: string): string {
  return `RUN-${runId.slice(0, 8).toUpperCase()}`
}

// ── Request schemas (routes/playbooks.ts) ─────────────────────────
export const startRunSchema = z.object({
  advisory_id: z.string().uuid(),
  context: z.string().trim().max(1000).optional(),
})

export const approveSchema = z.object({
  note: z.string().trim().max(500).optional(),
})

export const rejectSchema = z.object({
  reason: z.string().trim().min(3).max(500),
})

export const listRunsQuerySchema = z.object({
  playbook: z.string().max(64).optional(),
  status: z.enum(['running', 'waiting_approval', 'completed', 'failed', 'rejected', 'cancelled']).optional(),
  target_type: z.enum(['alert', 'advisory']).optional(),
  target_id: z.string().uuid().optional(),
  limit: z.coerce.number().int().min(1).max(100).default(30),
})
