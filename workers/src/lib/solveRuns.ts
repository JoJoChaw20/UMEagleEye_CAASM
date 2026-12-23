/**
 * solveRuns.ts - run + grant persistence for Solve, shared by the MCP tool report_fix_step_result and the
 * dashboard Solve routes. recordStepResult is evidence only (first report wins, never touches the advisory).
 * startRun creates or reuses the advisory's open 'mcp-fix' run; the run stays 'running' while steps are in
 * progress, so the one-active-run unique index holds. solve_grants holds at most one signed grant per step.
 * cancelSolveRun (the panel) and cancelIdleSolveRuns (the cron) cancel a run and delete its grants.
 */
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, jsonList, newId, rawStatement, row, rows } from '../db/d1Sql'
import { isUniqueViolation } from './fkViolation'
import type { FixPlanStep } from './fixPlan'

export const FIX_PLAYBOOK = 'mcp-fix'
export const RUN_NOT_FOUND = 'Run not found'
export const RUN_FINISHED = 'This fix run is finished or cancelled; no more results can be added to it.'
/**
 * The open statuses of an MCP fix run: the engine's open statuses, awaiting_detection (every step reported) and
 * awaiting_reconnect (a reboot step is done; the engineer resumes by hand). The one list for "still open":
 * the advisory's one open run, reports and the tenant switch-off cancel use it (the idle cancel a subset, R16).
 */
export const REPORTABLE = ['pending', 'running', 'waiting_approval', 'awaiting_detection', 'awaiting_reconnect']
/** A run in progress with no change to it, its steps or its grants for this long is cancelled by the cron. */
export const IDLE_MS = 24 * 3600_000
/**
 * Ruling R16: the statuses the idle cron cancels, the in-progress ones. 'awaiting_detection' is left out: every step
 * is reported and detection may take longer than 24 hours. The tenant switch-off still cancels every REPORTABLE run.
 */
export const IDLE_CANCELLABLE = REPORTABLE.filter(s => s !== 'awaiting_detection')
/** Step status strings are the engine's own ('done', 'failed', 'skipped'); the outcome is stored as the status. */
export const OUTCOMES = ['done', 'failed', 'skipped'] as const
export type Outcome = (typeof OUTCOMES)[number]

export interface RunCtx { tenantId: string; userId: string; advisoryId: string; assetId: string; planSteps: FixPlanStep[] }

interface RunRow { run_id: string; status: string; steps_snapshot: unknown }

async function findRun(db: DB, tenantId: string, advisoryId: string, runId?: string): Promise<RunRow | undefined> {
  return row<RunRow>(db, sql`
    SELECT run_id, status, steps_snapshot FROM playbook_runs
    WHERE tenant_id = ${tenantId} AND playbook_id = ${FIX_PLAYBOOK} AND target_type = 'advisory' AND target_id = ${advisoryId}
      AND status IN ${jsonList(REPORTABLE)} ${runId ? sql`AND run_id = ${runId}` : sql``}
    ORDER BY started_at DESC LIMIT 1`, { steps_snapshot: 'json' })
}

/**
 * The plan as the engineer saw it when the run started. params are kept so a grant can only sign what was shown:
 * the Solve routes refuse a step whose params or text changed since (an advisory regenerated in place keeps its
 * positional step ids and action keys, so those alone cannot tell).
 */
const snapshotOf = (planSteps: FixPlanStep[]) =>
  planSteps.map(s => ({ id: s.id, text: s.text, kind: s.kind, risk: s.risk, action_key: s.action_key, params: s.params ?? null }))

/** Insert statement for a new run; refused (no row) when the advisory already has an open one. */
function insertRun(db: DB, ctx: RunCtx, runId: string, snapshotJson: string) {
  return rawStatement(db, sql`
    INSERT INTO playbook_runs (run_id, tenant_id, playbook_id, playbook_name, steps_snapshot, target_type, target_id,
                               event_id, asset_id, status, started_by)
    SELECT ${runId}, ${ctx.tenantId}, ${FIX_PLAYBOOK}, 'Advisory fix (MCP)', ${snapshotJson}, 'advisory', ${ctx.advisoryId},
           (SELECT event_id FROM advisories WHERE advisory_id = ${ctx.advisoryId}), ${ctx.assetId}, 'running', ${ctx.userId}
    WHERE NOT EXISTS (SELECT 1 FROM playbook_runs WHERE tenant_id = ${ctx.tenantId} AND playbook_id = ${FIX_PLAYBOOK}
                      AND target_type = 'advisory' AND target_id = ${ctx.advisoryId} AND status IN ${jsonList(REPORTABLE)})`)
}

/**
 * The open run for this advisory, created in 'running' when there is none. A new run writes its
 * 'solve.run_started' audit row in the same batch; `created` says whether this call made it.
 */
export async function startRun(db: DB, ctx: RunCtx): Promise<{ run_id: string; created: boolean }> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const run = await findRun(db, ctx.tenantId, ctx.advisoryId)
    if (run) return { run_id: run.run_id, created: false }
    const runId = newId()
    const made = sql`EXISTS (SELECT 1 FROM playbook_runs WHERE run_id = ${runId})`
    try {
      await db.batch([
        insertRun(db, ctx, runId, JSON.stringify(snapshotOf(ctx.planSteps))),
        rawStatement(db, sql`
          INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
          SELECT ${ctx.userId}, ${ctx.tenantId}, 'solve.run_started', ${ctx.advisoryId}, NULL,
                 ${JSON.stringify({ run_id: runId, steps: ctx.planSteps.length })}
          WHERE ${made}`),
      ] as unknown as Parameters<typeof db.batch>[0])
    } catch (err) {
      if (isUniqueViolation(err)) continue      // a concurrent creator won: re-read and reuse it
      throw err
    }
    if (await row(db, sql`SELECT run_id FROM playbook_runs WHERE run_id = ${runId}`)) return { run_id: runId, created: true }
    // refused by the NOT EXISTS guard: another open run appeared in between; the next pass reuses it
  }
  throw new Error('Could not start the fix run; try again.')
}

/** The rows one statement of a db.batch answered (a RETURNING list). */
const returned = (r: unknown): Record<string, unknown>[] =>
  Array.isArray(r) ? r : ((r as { results?: Record<string, unknown>[] } | null)?.results ?? [])

/**
 * Cancels one open MCP fix run of the tenant, deletes its grants and writes 'solve.run_cancelled', in one batch.
 * The grants go first, while the run is still open, so a cancelled run never keeps one.
 */
export async function cancelSolveRun(db: DB, a: { tenantId: string; userId: string; runId: string }):
  Promise<'cancelled' | 'finished' | 'not_found'> {
  const at = new Date().toISOString()
  const open = sql`EXISTS (SELECT 1 FROM playbook_runs WHERE run_id = ${a.runId} AND tenant_id = ${a.tenantId}
    AND playbook_id = ${FIX_PLAYBOOK} AND status IN ${jsonList(REPORTABLE)})`
  const results = await db.batch([
    rawStatement(db, sql`DELETE FROM solve_grants WHERE run_id = ${a.runId} AND ${open}`),
    rawStatement(db, sql`
      UPDATE playbook_runs SET status = 'cancelled', completed_at = ${at}, updated_at = ${at}
      WHERE run_id = ${a.runId} AND tenant_id = ${a.tenantId} AND playbook_id = ${FIX_PLAYBOOK} AND status IN ${jsonList(REPORTABLE)}
      RETURNING run_id`),
    rawStatement(db, sql`
      INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
      SELECT ${a.userId}, ${a.tenantId}, 'solve.run_cancelled', target_id, NULL, json_object('run_id', run_id, 'reason', 'user')
      FROM playbook_runs WHERE run_id = ${a.runId} AND tenant_id = ${a.tenantId} AND status = 'cancelled' AND completed_at = ${at}`),
  ] as unknown as Parameters<typeof db.batch>[0])
  if (returned(results[1]).length) return 'cancelled'
  const exists = await row(db, sql`
    SELECT run_id FROM playbook_runs WHERE run_id = ${a.runId} AND tenant_id = ${a.tenantId} AND playbook_id = ${FIX_PLAYBOOK}`)
  return exists ? 'finished' : 'not_found'
}

/**
 * Cron: cancels MCP fix runs abandoned in progress (IDLE_CANCELLABLE: never a run waiting for detection, which may
 * take longer than a day) with no change for IDLE_MS (run row, step results and grants all older),
 * at most 100 per call in one UPDATE, then deletes their grants and writes one 'solve.run_cancelled' each.
 * A grant row left behind by a failed second step is harmless: grants are refused on a cancelled run.
 */
export async function cancelIdleSolveRuns(db: DB, now: Date): Promise<number> {
  const cutoff = new Date(now.getTime() - IDLE_MS).toISOString()
  const at = now.toISOString()
  const cancelled = await rows<{ run_id: string }>(db, sql`
    UPDATE playbook_runs SET status = 'cancelled', completed_at = ${at}, updated_at = ${at}
    WHERE run_id IN (
      SELECT r.run_id FROM playbook_runs r
      WHERE r.playbook_id = ${FIX_PLAYBOOK} AND r.status IN ${jsonList(IDLE_CANCELLABLE)} AND r.updated_at < ${cutoff}
        AND NOT EXISTS (SELECT 1 FROM playbook_run_steps s WHERE s.run_id = r.run_id AND s.updated_at >= ${cutoff})
        AND NOT EXISTS (SELECT 1 FROM solve_grants g WHERE g.run_id = r.run_id AND g.issued_at >= ${cutoff})
      ORDER BY r.updated_at LIMIT 100)
    RETURNING run_id`)
  if (!cancelled.length) return 0
  const ids = jsonList(cancelled.map(r => r.run_id))
  await db.batch([
    rawStatement(db, sql`DELETE FROM solve_grants WHERE run_id IN ${ids}`),
    rawStatement(db, sql`
      INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
      SELECT NULL, tenant_id, 'solve.run_cancelled', target_id, NULL, json_object('run_id', run_id, 'reason', 'idle')
      FROM playbook_runs WHERE run_id IN ${ids}`),
  ] as unknown as Parameters<typeof db.batch>[0])
  return cancelled.length
}

export interface StepReport { stepId: string; outcome: Outcome; runId?: string; note?: string; source: 'mcp' | 'local' }

export async function recordStepResult(db: DB, ctx: RunCtx, a: StepReport):
  Promise<{ run_id: string; step_id: string; outcome: string; recorded: boolean } | { error: string }> {
  const planStep = ctx.planSteps.find(s => s.id === a.stepId)
  if (!planStep) return { error: 'That step is not in the current fix plan.' }
  const outcome = a.outcome
  const note = a.note ? a.note.slice(0, 300) : undefined

  for (let attempt = 0; attempt < 3; attempt++) {
    const run = await findRun(db, ctx.tenantId, ctx.advisoryId, a.runId)
    if (a.runId && !run) {
      const closed = await row<{ run_id: string }>(db, sql`
        SELECT run_id FROM playbook_runs WHERE run_id = ${a.runId} AND tenant_id = ${ctx.tenantId}
          AND playbook_id = ${FIX_PLAYBOOK} AND target_type = 'advisory' AND target_id = ${ctx.advisoryId}`)
      return { error: closed ? RUN_FINISHED : RUN_NOT_FOUND }
    }
    const creating = !run
    const runId = run?.run_id ?? newId()
    const snapshot = (run?.steps_snapshot ?? snapshotOf(ctx.planSteps)) as { id: string }[]
    const stepIndex = Array.isArray(snapshot) ? snapshot.findIndex(s => s.id === a.stepId) : -1
    if (stepIndex < 0) return { error: 'That step is not part of this run; start from the current fix plan.' }

    const reportId = newId()
    const at = new Date().toISOString()
    const snapshotJson = JSON.stringify(snapshot)
    const reported = sql`EXISTS (SELECT 1 FROM playbook_run_steps WHERE run_id = ${runId} AND step_index = ${stepIndex}
      AND json_extract(output, '$.report_id') = ${reportId})`
    const output = JSON.stringify({ report_id: reportId, step_id: a.stepId, outcome, ...(note ? { note } : {}), reported_at: at })
    try {
      await db.batch([
        // only when there is no reusable run (a concurrent creator makes the unique index refuse this; then we re-read)
        ...(creating ? [insertRun(db, ctx, runId, snapshotJson)] : []),
        rawStatement(db, sql`
          INSERT INTO playbook_run_steps (run_id, step_index, kind, name, status, output, started_at, finished_at, updated_at)
          SELECT ${runId}, ${stepIndex}, ${planStep.kind}, ${planStep.text.slice(0, 200)}, ${outcome}, ${output}, ${at}, ${at}, ${at}
          WHERE EXISTS (SELECT 1 FROM playbook_runs WHERE run_id = ${runId} AND tenant_id = ${ctx.tenantId}
                        AND playbook_id = ${FIX_PLAYBOOK} AND target_id = ${ctx.advisoryId} AND status IN ${jsonList(REPORTABLE)})
          ON CONFLICT (run_id, step_index) DO NOTHING`),
        // no command output, no note: who, what, which step, which outcome, and where the report came from
        rawStatement(db, sql`
          INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
          SELECT ${ctx.userId}, ${ctx.tenantId}, 'solve.fix_step_reported', ${ctx.advisoryId}, NULL,
                 ${JSON.stringify({ run_id: runId, step_id: a.stepId, action_key: planStep.action_key, outcome, source: a.source })}
          WHERE ${reported}`),
        // every step of the run has a result: wait for detection. The advisory itself is never touched.
        rawStatement(db, sql`
          UPDATE playbook_runs SET status = 'awaiting_detection', updated_at = ${NOW_ISO}
          WHERE run_id = ${runId} AND tenant_id = ${ctx.tenantId} AND status = 'running' AND ${reported}
            AND (SELECT count(*) FROM playbook_run_steps WHERE run_id = ${runId} AND status IN ('done', 'failed', 'skipped'))
                >= json_array_length(steps_snapshot)`),
        // R13/R17: a reboot step reported done by the local tool. In this same write, so no grant for the next step
        // can be stored between the result and the wait (the grant store needs 'running'). After the detection
        // UPDATE above, so the last step stays 'awaiting_detection' (R15). The MCP tool has no reconnect flow.
        ...(a.source === 'local' && outcome === 'done' && planStep.needs_reboot ? [rawStatement(db, sql`
          UPDATE playbook_runs SET status = 'awaiting_reconnect', updated_at = ${NOW_ISO}
          WHERE run_id = ${runId} AND tenant_id = ${ctx.tenantId} AND status = 'running' AND ${reported}`)] : []),
      ] as unknown as Parameters<typeof db.batch>[0])
    } catch (err) {
      if (isUniqueViolation(err)) continue      // another report created the run first: re-read and reuse it
      throw err
    }
    const stored = await row<{ status: string; output: unknown }>(db, sql`
      SELECT status, output FROM playbook_run_steps WHERE run_id = ${runId} AND step_index = ${stepIndex}`, { output: 'json' })
    if (!stored) continue                          // run not created (lost a race) or closed in between: look again
    const mine = (stored.output as { report_id?: string } | null)?.report_id === reportId
    return { run_id: runId, step_id: a.stepId, outcome: stored.status, recorded: mine }
  }
  return { error: 'Could not record the result; try again.' }
}

// ── grants: at most one per (run, step) ────────────────────────────
export interface GrantRow { run_id: string; step_index: number; nonce: string; issued_at: string; expires_at: string }

/**
 * One statement: stores the grant row only while the run is 'running' and its tenant has Solve on, read in the same
 * statement, so a cancel, a switch-off, the idle cron or a reboot wait that commits after the caller's early reads
 * still wins. The primary key refuses a second row; RETURNING tells whether this call inserted. When nothing was
 * stored the reason is re-read: a row for the step means 'already_issued', otherwise the run is not open.
 */
export async function issueGrantRow(db: DB, g: { runId: string; stepIndex: number; nonce: string; issuedAt: string; expiresAt: string }):
  Promise<{ ok: true } | { ok: false; reason: 'already_issued' | 'not_open' }> {
  const inserted = await rows<{ nonce: string }>(db, sql`
    INSERT INTO solve_grants (run_id, step_index, nonce, issued_at, expires_at)
    SELECT ${g.runId}, ${g.stepIndex}, ${g.nonce}, ${g.issuedAt}, ${g.expiresAt}
    WHERE EXISTS (SELECT 1 FROM playbook_runs r JOIN tenants t ON t.tenant_id = r.tenant_id
                  WHERE r.run_id = ${g.runId} AND r.playbook_id = ${FIX_PLAYBOOK} AND r.status = 'running' AND t.solve_enabled = 1)
    ON CONFLICT (run_id, step_index) DO NOTHING
    RETURNING nonce`)
  if (inserted.length) return { ok: true }
  return { ok: false, reason: (await grantFor(db, g.runId, g.stepIndex)) ? 'already_issued' : 'not_open' }
}

export async function grantFor(db: DB, runId: string, stepIndex: number): Promise<GrantRow | null> {
  return (await row<GrantRow>(db, sql`
    SELECT run_id, step_index, nonce, issued_at, expires_at FROM solve_grants
    WHERE run_id = ${runId} AND step_index = ${stepIndex}`)) ?? null
}
