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
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { playbookForAlertType } from './builtins'
import { MAX_ACTIVE_RUNS_PER_TENANT, RECHECK_UNSUPPORTED, transition } from './logic'
import { STEP_HANDLERS, type RunRow, type StepHandler, type StepRow } from './steps'
import type { PlaybookStepMessage, StepKind, StepOutcome } from './types'

export interface QueueLike {
  send(body: PlaybookStepMessage, opts?: { delaySeconds?: number }): Promise<unknown>
}

export interface Caller { userId: string; role: string; tenantId?: string | null }

// eslint-disable-next-line @typescript-eslint/ban-types
export type Result<T = {}> = ({ ok: true } & T) | { ok: false; status: 400 | 403 | 404 | 409 | 429; error: string; runId?: string }

const ACTIVE_RUN = ['running', 'waiting_approval']
const ALREADY_ANSWERED = 'This approval was already answered, or the run is no longer waiting.'
const RUN_NOT_FOUND = 'Run not found'
const TENANT_CAP = `This company already has ${MAX_ACTIVE_RUNS_PER_TENANT} playbook runs going. Wait for one to finish.`

const first = <T>(r: { rows: unknown[] }): T | undefined => r.rows[0] as T | undefined
const message = (err: unknown) => (err instanceof Error ? err.message : String(err)).slice(0, 300)
const isUniqueViolation = (err: unknown): boolean => {
  const e = err as { code?: string; cause?: { code?: string } } | null
  return e?.code === '23505' || e?.cause?.code === '23505'
}

async function send(queue: QueueLike, runId: string, stepIndex: number, delaySeconds = 0): Promise<void> {
  const body: PlaybookStepMessage = { type: 'playbook_step', runId, stepIndex }
  await queue.send(body, delaySeconds > 0 ? { delaySeconds } : undefined)
}

// ── Start ──────────────────────────────────────────────────────────
/**
 * Starts the verification playbook for an advisory of the caller's tenant. The playbook is chosen
 * from the advisory's alert type; a type a re-scan cannot verify is refused before anything is
 * written. The tenant's active-run cap is checked in the same INSERT that creates the run.
 */
export async function startRun(
  db: DB, queue: QueueLike, user: Caller, input: { advisory_id: string; context?: string },
): Promise<Result<{ runId: string }>> {
  if (!user.tenantId) return { ok: false, status: 403, error: 'Playbooks run inside a company account.' }

  const target = first<{ event_id: string; asset_id: string; event_type: string }>(await db.execute(sql`
    SELECT e.event_id, e.asset_id, e.event_type::text AS event_type FROM advisories v
    JOIN events e ON e.event_id = v.event_id JOIN assets a ON a.asset_id = e.asset_id
    WHERE v.advisory_id = ${input.advisory_id} AND a.tenant_id = ${user.tenantId}`))
  if (!target) return { ok: false, status: 404, error: 'Advisory not found' }
  const playbook = playbookForAlertType(target.event_type)
  if (!playbook) return { ok: false, status: 400, error: RECHECK_UNSUPPORTED }

  let runId: string | undefined
  try {
    runId = first<{ run_id: string }>(await db.execute(sql`
      WITH run AS (
        INSERT INTO playbook_runs (tenant_id, playbook_id, playbook_name, steps_snapshot, target_type, target_id,
                                   event_id, asset_id, context, started_by)
        SELECT ${user.tenantId}::uuid, ${playbook.id}, ${playbook.name}, ${JSON.stringify(playbook.steps)}::jsonb,
               'advisory', ${input.advisory_id}::uuid, ${target.event_id}::uuid, ${target.asset_id}::uuid,
               ${input.context || null}, ${user.userId}::uuid
        WHERE (SELECT count(*) FROM playbook_runs
               WHERE tenant_id = ${user.tenantId} AND status IN ${ACTIVE_RUN}) < ${MAX_ACTIVE_RUNS_PER_TENANT}
        RETURNING run_id
      ), steps AS (
        INSERT INTO playbook_run_steps (run_id, step_index, kind, name)
        SELECT run.run_id, (s.ord - 1)::int, s.elem->>'kind', s.elem->>'name'
        FROM run, jsonb_array_elements(${JSON.stringify(playbook.steps)}::jsonb) WITH ORDINALITY AS s(elem, ord)
        RETURNING 1
      ), aud AS (
        INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
        SELECT ${user.userId}::uuid, ${user.tenantId}::uuid, 'playbook_run_started', run.run_id::text, NULL,
               jsonb_build_object('playbook', ${playbook.id}::text, 'advisory_id', ${input.advisory_id}::text)
        FROM run
        RETURNING 1
      )
      SELECT run_id, (SELECT count(*) FROM steps)::int AS steps, (SELECT count(*) FROM aud)::int AS audited FROM run`))?.run_id
  } catch (err) {
    if (!isUniqueViolation(err)) throw err
    const active = first<{ run_id: string }>(await db.execute(sql`
      SELECT run_id FROM playbook_runs
      WHERE tenant_id = ${user.tenantId} AND playbook_id = ${playbook.id} AND target_type = 'advisory'
        AND target_id = ${input.advisory_id} AND status IN ${ACTIVE_RUN}
      LIMIT 1`))
    return { ok: false, status: 409, error: 'A verification playbook is already running for this advisory.', runId: active?.run_id }
  }
  if (!runId) return { ok: false, status: 429, error: TENANT_CAP }

  try {
    await send(queue, runId, 0)
  } catch (err) {
    await db.execute(sql`
      UPDATE playbook_runs SET status = 'failed', error = 'The first step could not be queued. Run the playbook again.',
        completed_at = now(), updated_at = now()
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
  const claimed = first<{ prior: string }>(await db.execute(sql`
    UPDATE playbook_run_steps s
    SET status = 'running', attempts = s.attempts + 1, started_at = COALESCE(s.started_at, now()), updated_at = now()
    FROM playbook_runs r, (SELECT status AS prior FROM playbook_run_steps
                           WHERE run_id = ${msg.runId} AND step_index = ${msg.stepIndex}) p
    WHERE s.run_id = ${msg.runId} AND s.step_index = ${msg.stepIndex}
      AND r.run_id = s.run_id AND r.status = 'running' AND r.current_step = ${msg.stepIndex}
      AND (s.status IN ('pending', 'waiting') OR (s.status = 'running' AND s.updated_at < now() - interval '2 minutes'))
    RETURNING p.prior`))
  if (!claimed) return 'skipped'

  const loaded = first<{ run: RunRow; steps: StepRow[] }>(await db.execute(sql`
    SELECT row_to_json(r) AS run,
      (SELECT json_agg(s ORDER BY s.step_index) FROM playbook_run_steps s WHERE s.run_id = r.run_id) AS steps
    FROM playbook_runs r WHERE r.run_id = ${msg.runId}`))
  if (!loaded) return 'skipped'
  const { run, steps } = loaded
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
      const prior = claimed.prior === 'waiting' ? 'waiting' : 'pending'
      await db.execute(sql`
        UPDATE playbook_run_steps SET status = ${prior}, updated_at = now()
        WHERE run_id = ${msg.runId} AND step_index = ${msg.stepIndex} AND status = 'running'`)
      throw err
    }
  }

  const t = transition(run.steps_snapshot.length, msg.stepIndex, outcome)
  const scanId = typeof outcome.output['scan_id'] === 'string' ? outcome.output['scan_id'] : null
  const saved = first<{ run_updated: number }>(await db.execute(sql`
    WITH run AS (
      UPDATE playbook_runs SET status = ${t.run.status}, current_step = ${t.run.currentStep}, outcome = ${t.run.outcome},
        error = ${t.run.error}, completed_at = CASE WHEN ${t.run.finished}::boolean THEN now() ELSE completed_at END,
        updated_at = now()
      WHERE run_id = ${msg.runId} AND status = 'running' AND current_step = ${msg.stepIndex}
      RETURNING run_id
    ), st AS (
      UPDATE playbook_run_steps SET status = ${t.step.status}, output = output || ${JSON.stringify(outcome.output)}::jsonb,
        scan_id = COALESCE(${scanId}::uuid, scan_id),
        finished_at = CASE WHEN ${t.step.finished}::boolean THEN now() ELSE finished_at END, updated_at = now()
      WHERE run_id = ${msg.runId} AND step_index = ${msg.stepIndex} AND EXISTS (SELECT 1 FROM run)
      RETURNING 1
    ), skip AS (
      UPDATE playbook_run_steps SET status = 'skipped', updated_at = now()
      WHERE run_id = ${msg.runId} AND step_index > ${msg.stepIndex} AND ${t.run.finished}::boolean
        AND status IN ('pending', 'waiting') AND EXISTS (SELECT 1 FROM run)
      RETURNING 1
    )
    SELECT (SELECT count(*) FROM run)::int AS run_updated, (SELECT count(*) FROM st)::int AS steps,
           (SELECT count(*) FROM skip)::int AS skipped`))
  if (saved?.run_updated && t.enqueue) {
    // The step is saved; a lost send must not undo it. nudgeStalledRuns re-sends a stalled step.
    try { await send(queue, msg.runId, t.enqueue.stepIndex, t.enqueue.delaySeconds) } catch (err) { console.error('[playbook] next step not queued:', message(err)) }
  }
  return 'ran'
}

// ── Gates ──────────────────────────────────────────────────────────
async function notAnswerable(db: DB, user: Caller, runId: string): Promise<Result> {
  const exists = first<{ status: string }>(await db.execute(sql`
    SELECT status FROM playbook_runs WHERE run_id = ${runId} AND tenant_id = ${user.tenantId ?? null}`))
  return exists ? { ok: false, status: 409, error: ALREADY_ANSWERED } : { ok: false, status: 404, error: RUN_NOT_FOUND }
}

export async function approveGate(db: DB, queue: QueueLike, user: Caller, runId: string, stepIndex: number, note?: string): Promise<Result> {
  if (!user.tenantId) return { ok: false, status: 404, error: RUN_NOT_FOUND }
  const r = first<{ status: string; current_step: number }>(await db.execute(sql`
    WITH st AS (
      UPDATE playbook_run_steps s SET status = 'approved', approval_by = ${user.userId}, approval_at = now(),
        approval_note = ${note || null}, finished_at = now(), updated_at = now()
      FROM playbook_runs r
      WHERE s.run_id = ${runId} AND s.step_index = ${stepIndex} AND s.status = 'awaiting_approval'
        AND r.run_id = s.run_id AND r.tenant_id = ${user.tenantId} AND r.status = 'waiting_approval'
        AND r.current_step = ${stepIndex}
      RETURNING s.run_id, jsonb_array_length(r.steps_snapshot) AS step_count
    ), run AS (
      UPDATE playbook_runs r SET
        status = CASE WHEN ${stepIndex} + 1 >= st.step_count THEN 'completed' ELSE 'running' END,
        current_step = LEAST(${stepIndex} + 1, st.step_count - 1),
        completed_at = CASE WHEN ${stepIndex} + 1 >= st.step_count THEN now() ELSE NULL END,
        updated_at = now()
      FROM st WHERE r.run_id = st.run_id
      RETURNING r.status, r.current_step
    ), aud AS (
      INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
      SELECT ${user.userId}::uuid, ${user.tenantId}::uuid, 'playbook_gate_approved', st.run_id::text, NULL,
             jsonb_build_object('step_index', ${stepIndex}::int, 'note', ${note || null}::text)
      FROM st
      RETURNING 1
    )
    SELECT status, current_step, (SELECT count(*) FROM aud)::int AS audited FROM run`))
  if (!r) return notAnswerable(db, user, runId)
  if (r.status === 'running') {
    // The approval is saved and audited; a lost send is recovered by nudgeStalledRuns.
    try { await send(queue, runId, r.current_step) } catch (err) { console.error('[playbook] step after approval not queued:', message(err)) }
  }
  return { ok: true }
}

export async function rejectGate(db: DB, user: Caller, runId: string, stepIndex: number, reason: string): Promise<Result> {
  if (!user.tenantId) return { ok: false, status: 404, error: RUN_NOT_FOUND }
  const r = first<{ run_id: string }>(await db.execute(sql`
    WITH st AS (
      UPDATE playbook_run_steps s SET status = 'rejected', approval_by = ${user.userId}, approval_at = now(),
        approval_note = ${reason}, finished_at = now(), updated_at = now()
      FROM playbook_runs r
      WHERE s.run_id = ${runId} AND s.step_index = ${stepIndex} AND s.status = 'awaiting_approval'
        AND r.run_id = s.run_id AND r.tenant_id = ${user.tenantId} AND r.status = 'waiting_approval'
        AND r.current_step = ${stepIndex}
      RETURNING s.run_id
    ), run AS (
      UPDATE playbook_runs r SET status = 'rejected', error = ${reason}, completed_at = now(), updated_at = now()
      FROM st WHERE r.run_id = st.run_id
      RETURNING r.run_id
    ), rest AS (
      UPDATE playbook_run_steps SET status = 'skipped', updated_at = now()
      WHERE run_id IN (SELECT run_id FROM st) AND step_index > ${stepIndex} AND status IN ('pending', 'waiting')
      RETURNING 1
    ), aud AS (
      INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
      SELECT ${user.userId}::uuid, ${user.tenantId}::uuid, 'playbook_gate_rejected', st.run_id::text, NULL,
             jsonb_build_object('step_index', ${stepIndex}::int, 'reason', ${reason}::text)
      FROM st
      RETURNING 1
    )
    SELECT run_id, (SELECT count(*) FROM rest)::int AS skipped, (SELECT count(*) FROM aud)::int AS audited FROM run`))
  return r ? { ok: true } : notAnswerable(db, user, runId)
}

export async function cancelRun(db: DB, user: Caller, runId: string): Promise<Result> {
  if (!user.tenantId) return { ok: false, status: 404, error: RUN_NOT_FOUND }
  const r = first<{ run_id: string }>(await db.execute(sql`
    WITH run AS (
      UPDATE playbook_runs SET status = 'cancelled', completed_at = now(), updated_at = now()
      WHERE run_id = ${runId} AND tenant_id = ${user.tenantId} AND status IN ${ACTIVE_RUN}
      RETURNING run_id
    ), st AS (
      UPDATE playbook_run_steps SET status = 'skipped', updated_at = now()
      WHERE run_id IN (SELECT run_id FROM run) AND status IN ('pending', 'waiting', 'running', 'awaiting_approval')
      RETURNING 1
    ), aud AS (
      INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
      SELECT ${user.userId}::uuid, ${user.tenantId}::uuid, 'playbook_run_cancelled', run.run_id::text, NULL, NULL
      FROM run
      RETURNING 1
    )
    SELECT run_id, (SELECT count(*) FROM st)::int AS skipped, (SELECT count(*) FROM aud)::int AS audited FROM run`))
  if (r) return { ok: true }
  const exists = first<{ status: string }>(await db.execute(sql`
    SELECT status FROM playbook_runs WHERE run_id = ${runId} AND tenant_id = ${user.tenantId}`))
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
  const r = await db.execute(sql`
    UPDATE playbook_run_steps s
    SET status = CASE WHEN s.status = 'running' THEN 'pending' ELSE s.status END, updated_at = now()
    FROM playbook_runs r
    WHERE r.run_id = s.run_id AND r.run_id IN ${runIds} AND r.status = 'running' AND s.step_index = r.current_step
      AND s.status IN ('pending', 'waiting', 'running') AND s.updated_at < now() - interval '10 minutes'
    RETURNING s.run_id, s.step_index`)
  const rows = r.rows as { run_id: string; step_index: number }[]
  for (const row of rows) await send(queue, row.run_id, row.step_index)
  return rows.length
}
