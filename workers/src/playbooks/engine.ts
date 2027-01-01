/**
 * playbooks/engine.ts — starts playbook runs, runs one step per queue message, answers gates.
 *
 * Every queue message names one step. Before anything runs, the step is claimed with a
 * conditional UPDATE (pending or waiting, or running but stale after 2 minutes, and the run is
 * running at that step), so a duplicate delivery of the same message finds nothing to claim.
 * The step's outcome goes through transition() (logic.ts) and is saved in one statement that
 * only applies while the run is still running (a cancel in the meantime wins). Waits are delayed
 * queue messages, so nothing here needs cron (staging has none).
 *
 * Gates, rejects and cancels are single statements scoped to the caller's tenant, each writing its
 * audit record in the same statement. A second answer to a gate finds nothing and gets 409.
 */
import { sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, isoShift, jsonList, jsonMerge, newId, rawStatement, row, rows } from '../db/d1Sql'
import { isUniqueViolation } from '../lib/fkViolation'
import { playbookForAlertType } from './builtins'
import { MAX_ACTIVE_RUNS_PER_TENANT, RECHECK_UNSUPPORTED, transition } from './logic'
import { STEP_HANDLERS, type RunRow, type StepHandler, type StepRow } from './steps'
import type { PlaybookStepMessage, StepKind, StepOutcome } from './types'

export interface QueueLike {
  send(body: PlaybookStepMessage, opts?: { delaySeconds?: number }): Promise<unknown>
}

export interface Caller { userId: string; role: string; tenantId?: string | null }
/** Who starts a run: a person, or the learning sweep (playbooks/learn.ts) with no user. */
export type Starter = Omit<Caller, 'userId'> & { userId: string | null }

// eslint-disable-next-line @typescript-eslint/ban-types
export type Result<T = {}> = ({ ok: true } & T) | { ok: false; status: 400 | 403 | 404 | 409 | 429; error: string; runId?: string }

const ACTIVE_RUN = ['running', 'waiting_approval']
const ALREADY_ANSWERED = 'This approval was already answered, or the run is no longer waiting.'
const RUN_NOT_FOUND = 'Run not found'
const TENANT_CAP = `This company already has ${MAX_ACTIVE_RUNS_PER_TENANT} playbook runs going. Wait for one to finish.`

const message = (err: unknown) => (err instanceof Error ? err.message : String(err)).slice(0, 300)

/** The rows one statement of a db.batch answered (a RETURNING list). */
const returned = (r: unknown): Record<string, unknown>[] =>
  Array.isArray(r) ? r : ((r as { results?: Record<string, unknown>[] } | null)?.results ?? [])

/** The audit record of a playbook action, written in the same batch as the change it records; `guard` says the change happened. */
function auditStatement(db: DB, user: Starter, action: string, target: SQL, newState: SQL | null, guard: SQL) {
  return rawStatement(db, sql`
    INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
    SELECT ${user.userId}, ${user.tenantId ?? null}, ${action}, ${target}, NULL, ${newState ?? sql`NULL`}
    WHERE ${guard}`)
}

async function send(queue: QueueLike, runId: string, stepIndex: number, delaySeconds = 0): Promise<void> {
  const body: PlaybookStepMessage = { type: 'playbook_step', runId, stepIndex }
  await queue.send(body, delaySeconds > 0 ? { delaySeconds } : undefined)
}

// ── Start ──────────────────────────────────────────────────────────
/**
 * Starts the verification playbook for an advisory of the caller's tenant. The playbook is chosen
 * from the advisory's alert type; a type a re-scan cannot verify is refused before anything is
 * written. The tenant's active-run cap is checked in the same INSERT that creates the run; the run,
 * its steps and the audit record go in one batch (a transaction on D1). `auto`: started by the learning sweep
 * (no user: started_by NULL, auto_started 1, audited as playbook_run_auto_started); the approval step is the same.
 */
export async function startRun(
  db: DB, queue: QueueLike, user: Starter, input: { advisory_id: string; context?: string }, opts: { auto?: boolean } = {},
): Promise<Result<{ runId: string }>> {
  if (!user.tenantId) return { ok: false, status: 403, error: 'Playbooks run inside a company account.' }

  const target = await row<{ event_id: string; asset_id: string; event_type: string }>(db, sql`
    SELECT e.event_id, e.asset_id, e.event_type AS event_type FROM advisories v
    JOIN events e ON e.event_id = v.event_id JOIN assets a ON a.asset_id = e.asset_id
    WHERE v.advisory_id = ${input.advisory_id} AND a.tenant_id = ${user.tenantId}`)
  if (!target) return { ok: false, status: 404, error: 'Advisory not found' }
  const playbook = playbookForAlertType(target.event_type)
  if (!playbook) return { ok: false, status: 400, error: RECHECK_UNSUPPORTED }

  const runId = newId()
  const stepsJson = JSON.stringify(playbook.steps)
  const created = sql`EXISTS (SELECT 1 FROM playbook_runs WHERE run_id = ${runId})`
  try {
    await db.batch([
      rawStatement(db, sql`
        INSERT INTO playbook_runs (run_id, tenant_id, playbook_id, playbook_name, steps_snapshot, target_type, target_id,
                                   event_id, asset_id, context, started_by, auto_started)
        SELECT ${runId}, ${user.tenantId}, ${playbook.id}, ${playbook.name}, ${stepsJson},
               'advisory', ${input.advisory_id}, ${target.event_id}, ${target.asset_id},
               ${input.context || null}, ${opts.auto ? null : user.userId}, ${opts.auto ? 1 : 0}
        WHERE (SELECT count(*) FROM playbook_runs
               WHERE tenant_id = ${user.tenantId} AND playbook_id <> 'mcp-fix' AND status IN ${jsonList(ACTIVE_RUN)}) < ${MAX_ACTIVE_RUNS_PER_TENANT}`),
      rawStatement(db, sql`
        INSERT INTO playbook_run_steps (run_id, step_index, kind, name)
        SELECT ${runId}, CAST(s.key AS INTEGER), json_extract(s.value, '$.kind'), json_extract(s.value, '$.name')
        FROM json_each(${stepsJson}) s WHERE ${created}`),
      auditStatement(db, opts.auto ? { ...user, userId: null } : user, opts.auto ? 'playbook_run_auto_started' : 'playbook_run_started', sql`${runId}`,
        sql`json_object('playbook', ${playbook.id}, 'advisory_id', ${input.advisory_id})`, created),
    ])
  } catch (err) {
    if (!isUniqueViolation(err)) throw err
    const active = await row<{ run_id: string }>(db, sql`
      SELECT run_id FROM playbook_runs
      WHERE tenant_id = ${user.tenantId} AND playbook_id = ${playbook.id} AND target_type = 'advisory'
        AND target_id = ${input.advisory_id} AND status IN ${jsonList(ACTIVE_RUN)}
      LIMIT 1`)
    return { ok: false, status: 409, error: 'A verification playbook is already running for this advisory.', runId: active?.run_id }
  }
  if (!await row(db, sql`SELECT run_id FROM playbook_runs WHERE run_id = ${runId}`)) return { ok: false, status: 429, error: TENANT_CAP }

  try {
    await send(queue, runId, 0)
  } catch (err) {
    await db.run(sql`
      UPDATE playbook_runs SET status = 'failed', error = 'The first step could not be queued. Run the playbook again.',
        completed_at = ${NOW_ISO}, updated_at = ${NOW_ISO}
      WHERE run_id = ${runId}`)
    throw err
  }
  return { ok: true, runId }
}

// ── Run one step ───────────────────────────────────────────────────
export async function runStep(
  db: DB, queue: QueueLike, msg: PlaybookStepMessage,
  opts: { deliveryAttempt?: number; now?: number; handlers?: Record<StepKind, StepHandler> } = {},
): Promise<'ran' | 'skipped'> {
  const handlers = opts.handlers ?? STEP_HANDLERS
  // The claim is one conditional UPDATE (no row lock on D1): of two deliveries only one changes the row. It names the
  // status it read, so the step cannot change hands between the read and the claim.
  const before = await row<{ status: string }>(db, sql`
    SELECT status FROM playbook_run_steps WHERE run_id = ${msg.runId} AND step_index = ${msg.stepIndex}`)
  if (!before) return 'skipped'
  const claimed = await rows<{ step_index: number }>(db, sql`
    UPDATE playbook_run_steps
    SET status = 'running', attempts = attempts + 1, started_at = COALESCE(started_at, ${NOW_ISO}), updated_at = ${NOW_ISO}
    WHERE run_id = ${msg.runId} AND step_index = ${msg.stepIndex} AND status = ${before.status}
      AND (status IN ('pending', 'waiting') OR (status = 'running' AND updated_at < ${isoShift('-2 minutes')}))
      AND EXISTS (SELECT 1 FROM playbook_runs r WHERE r.run_id = playbook_run_steps.run_id
                  AND r.status = 'running' AND r.current_step = ${msg.stepIndex})
    RETURNING step_index`)
  if (!claimed.length) return 'skipped'

  const run = await row<RunRow>(db, sql`SELECT * FROM playbook_runs WHERE run_id = ${msg.runId}`, { steps_snapshot: 'json' })
  if (!run) return 'skipped'
  const steps = await rows<StepRow>(db, sql`
    SELECT * FROM playbook_run_steps WHERE run_id = ${msg.runId} ORDER BY step_index`, { output: 'json' })
  const step = steps.find(s => s.step_index === msg.stepIndex)!
  const now = opts.now ?? Date.now()

  let outcome: StepOutcome
  try {
    outcome = await handlers[step.kind]({ db, run, step, steps, now })
  } catch (err) {
    if ((opts.deliveryAttempt ?? 1) >= 3) {
      outcome = { kind: 'fail', reason: `This step failed three times: ${message(err)}.`, output: {} }
    } else {
      // Give the step back so the queue's retry can claim it again.
      const prior = before.status === 'waiting' ? 'waiting' : 'pending'
      await db.run(sql`
        UPDATE playbook_run_steps SET status = ${prior}, updated_at = ${NOW_ISO}
        WHERE run_id = ${msg.runId} AND step_index = ${msg.stepIndex} AND status = 'running'`)
      throw err
    }
  }

  const t = transition(run.steps_snapshot.length, msg.stepIndex, outcome)
  const scanId = typeof outcome.output['scan_id'] === 'string' ? outcome.output['scan_id'] : null
  // One batch (a transaction). The run's own UPDATE goes last: the other two test that the run is still running at this
  // step, so a cancel in the meantime wins and nothing is half saved.
  const stillRunning = sql`EXISTS (SELECT 1 FROM playbook_runs WHERE run_id = ${msg.runId} AND status = 'running' AND current_step = ${msg.stepIndex})`
  const results = await db.batch([
    rawStatement(db, sql`
      UPDATE playbook_run_steps SET status = ${t.step.status}, output = ${jsonMerge(sql`output`, outcome.output)},
        scan_id = COALESCE(${scanId}, scan_id),
        finished_at = ${t.step.finished ? NOW_ISO : sql`finished_at`}, updated_at = ${NOW_ISO}
      WHERE run_id = ${msg.runId} AND step_index = ${msg.stepIndex} AND ${stillRunning}`),
    rawStatement(db, sql`
      UPDATE playbook_run_steps SET status = 'skipped', updated_at = ${NOW_ISO}
      WHERE run_id = ${msg.runId} AND step_index > ${msg.stepIndex} AND ${t.run.finished ? sql`1` : sql`0`}
        AND status IN ('pending', 'waiting') AND ${stillRunning}`),
    rawStatement(db, sql`
      UPDATE playbook_runs SET status = ${t.run.status}, current_step = ${t.run.currentStep}, outcome = ${t.run.outcome},
        error = ${t.run.error}, completed_at = ${t.run.finished ? NOW_ISO : sql`completed_at`}, updated_at = ${NOW_ISO}
      WHERE run_id = ${msg.runId} AND status = 'running' AND current_step = ${msg.stepIndex}
      RETURNING run_id`),
  ] as unknown as Parameters<typeof db.batch>[0])
  const runUpdated = returned(results[2]).length > 0
  if (runUpdated && t.enqueue) {
    // The step is saved; a lost send must not undo it. nudgeStalledRuns re-sends a stalled step.
    try { await send(queue, msg.runId, t.enqueue.stepIndex, t.enqueue.delaySeconds) } catch (err) { console.error('[playbook] next step not queued:', message(err)) }
  }
  return 'ran'
}

// ── Gates ──────────────────────────────────────────────────────────
async function notAnswerable(db: DB, user: Caller, runId: string): Promise<Result> {
  const exists = await row<{ status: string }>(db, sql`
    SELECT status FROM playbook_runs WHERE run_id = ${runId} AND tenant_id = ${user.tenantId ?? null}`)
  return exists ? { ok: false, status: 409, error: ALREADY_ANSWERED } : { ok: false, status: 404, error: RUN_NOT_FOUND }
}

/**
 * The step UPDATE, the run UPDATE and the audit record are one batch. A later statement runs only when the step
 * statement changed this caller's row: that row says status, answerer and the exact time of this call (`at`).
 */
function answeredStep(runId: string, stepIndex: number, status: 'approved' | 'rejected', userId: string, at: string): SQL {
  return sql`EXISTS (SELECT 1 FROM playbook_run_steps s WHERE s.run_id = ${runId} AND s.step_index = ${stepIndex}
    AND s.status = ${status} AND s.approval_by = ${userId} AND s.approval_at = ${at})`
}

function gateOpen(tenantId: string, stepIndex: number): SQL {
  return sql`EXISTS (SELECT 1 FROM playbook_runs r WHERE r.run_id = playbook_run_steps.run_id AND r.tenant_id = ${tenantId}
    AND r.status = 'waiting_approval' AND r.current_step = ${stepIndex})`
}

export async function approveGate(db: DB, queue: QueueLike, user: Caller, runId: string, stepIndex: number, note?: string): Promise<Result> {
  if (!user.tenantId) return { ok: false, status: 404, error: RUN_NOT_FOUND }
  const at = new Date().toISOString()
  const answered = answeredStep(runId, stepIndex, 'approved', user.userId, at)
  const results = await db.batch([
    rawStatement(db, sql`
      UPDATE playbook_run_steps SET status = 'approved', approval_by = ${user.userId}, approval_at = ${at},
        approval_note = ${note || null}, finished_at = ${at}, updated_at = ${at}
      WHERE run_id = ${runId} AND step_index = ${stepIndex} AND status = 'awaiting_approval' AND ${gateOpen(user.tenantId, stepIndex)}
      RETURNING step_index`),
    rawStatement(db, sql`
      UPDATE playbook_runs SET
        status = CASE WHEN ${stepIndex} + 1 >= json_array_length(steps_snapshot) THEN 'completed' ELSE 'running' END,
        current_step = min(${stepIndex} + 1, json_array_length(steps_snapshot) - 1),
        completed_at = CASE WHEN ${stepIndex} + 1 >= json_array_length(steps_snapshot) THEN ${at} ELSE NULL END,
        updated_at = ${at}
      WHERE run_id = ${runId} AND tenant_id = ${user.tenantId} AND status = 'waiting_approval' AND current_step = ${stepIndex}
        AND ${answered}
      RETURNING status, current_step`),
    auditStatement(db, user, 'playbook_gate_approved', sql`${runId}`,
      sql`json_object('step_index', ${stepIndex}, 'note', ${note || null})`, answered),
  ] as unknown as Parameters<typeof db.batch>[0])
  const r = returned(results[1])[0] as { status: string; current_step: number } | undefined
  if (!r) return notAnswerable(db, user, runId)
  if (r.status === 'running') {
    // The approval is saved and audited; a lost send is recovered by nudgeStalledRuns.
    try { await send(queue, runId, Number(r.current_step)) } catch (err) { console.error('[playbook] step after approval not queued:', message(err)) }
  }
  return { ok: true }
}

export async function rejectGate(db: DB, user: Caller, runId: string, stepIndex: number, reason: string): Promise<Result> {
  if (!user.tenantId) return { ok: false, status: 404, error: RUN_NOT_FOUND }
  const at = new Date().toISOString()
  const answered = answeredStep(runId, stepIndex, 'rejected', user.userId, at)
  const results = await db.batch([
    rawStatement(db, sql`
      UPDATE playbook_run_steps SET status = 'rejected', approval_by = ${user.userId}, approval_at = ${at},
        approval_note = ${reason}, finished_at = ${at}, updated_at = ${at}
      WHERE run_id = ${runId} AND step_index = ${stepIndex} AND status = 'awaiting_approval' AND ${gateOpen(user.tenantId, stepIndex)}
      RETURNING step_index`),
    rawStatement(db, sql`
      UPDATE playbook_run_steps SET status = 'skipped', updated_at = ${at}
      WHERE run_id = ${runId} AND step_index > ${stepIndex} AND status IN ('pending', 'waiting') AND ${answered}`),
    rawStatement(db, sql`
      UPDATE playbook_runs SET status = 'rejected', error = ${reason}, completed_at = ${at}, updated_at = ${at}
      WHERE run_id = ${runId} AND tenant_id = ${user.tenantId} AND status = 'waiting_approval' AND current_step = ${stepIndex}
        AND ${answered}
      RETURNING run_id`),
    auditStatement(db, user, 'playbook_gate_rejected', sql`${runId}`,
      sql`json_object('step_index', ${stepIndex}, 'reason', ${reason})`, answered),
  ] as unknown as Parameters<typeof db.batch>[0])
  return returned(results[2]).length ? { ok: true } : notAnswerable(db, user, runId)
}

export async function cancelRun(db: DB, user: Caller, runId: string): Promise<Result> {
  if (!user.tenantId) return { ok: false, status: 404, error: RUN_NOT_FOUND }
  const at = new Date().toISOString()
  const results = await db.batch([
    rawStatement(db, sql`
      UPDATE playbook_run_steps SET status = 'skipped', updated_at = ${at}
      WHERE run_id = ${runId} AND status IN ('pending', 'waiting', 'running', 'awaiting_approval')
        AND EXISTS (SELECT 1 FROM playbook_runs r WHERE r.run_id = playbook_run_steps.run_id AND r.tenant_id = ${user.tenantId}
                    AND r.status IN ${jsonList(ACTIVE_RUN)})`),
    rawStatement(db, sql`
      UPDATE playbook_runs SET status = 'cancelled', completed_at = ${at}, updated_at = ${at}
      WHERE run_id = ${runId} AND tenant_id = ${user.tenantId} AND status IN ${jsonList(ACTIVE_RUN)}
      RETURNING run_id`),
    auditStatement(db, user, 'playbook_run_cancelled', sql`${runId}`, null,
      sql`EXISTS (SELECT 1 FROM playbook_runs WHERE run_id = ${runId} AND tenant_id = ${user.tenantId} AND status = 'cancelled' AND completed_at = ${at})`),
  ] as unknown as Parameters<typeof db.batch>[0])
  if (returned(results[1]).length) return { ok: true }
  const exists = await row<{ status: string }>(db, sql`
    SELECT status FROM playbook_runs WHERE run_id = ${runId} AND tenant_id = ${user.tenantId}`)
  return exists ? { ok: false, status: 409, error: 'This run has already finished.' } : { ok: false, status: 404, error: RUN_NOT_FOUND }
}

// ── Recovery ───────────────────────────────────────────────────────
/**
 * Re-sends the current step of a running run whose step has not moved for 10 minutes: a queue
 * message that was lost (a failed send after a save, an approval whose next step was not queued,
 * an invocation that died mid-step). Waits are at most 5 minutes, so 10 minutes means stalled.
 * The UPDATE marks the step as nudged in the same statement, so concurrent readers send once; a
 * stale 'running' step goes back to 'pending' so the conditional claim can take it again.
 */
export async function nudgeStalledRuns(db: DB, queue: QueueLike, runIds: string[]): Promise<number> {
  if (runIds.length === 0) return 0
  const stalled = await rows<{ run_id: string; step_index: number }>(db, sql`
    UPDATE playbook_run_steps
    SET status = CASE WHEN status = 'running' THEN 'pending' ELSE status END, updated_at = ${NOW_ISO}
    WHERE run_id IN ${jsonList(runIds)} AND status IN ('pending', 'waiting', 'running') AND updated_at < ${isoShift('-10 minutes')}
      AND EXISTS (SELECT 1 FROM playbook_runs r WHERE r.run_id = playbook_run_steps.run_id
                  AND r.status = 'running' AND r.current_step = playbook_run_steps.step_index)
    RETURNING run_id, step_index`)
  for (const s of stalled) await send(queue, s.run_id, Number(s.step_index))
  return stalled.length
}
