/**
 * solveRuns.ts - run + grant persistence for Solve, shared by the MCP tool report_fix_step_result and the
 * dashboard Solve routes. recordStepResult is evidence only (first report wins, never touches the advisory).
 * startRun creates or reuses the advisory's open 'mcp-fix' run; the run stays 'running' while steps are in
 * progress, so the one-active-run unique index holds. solve_grants holds at most one signed grant per step.
 */
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, jsonList, newId, rawStatement, row, rows } from '../db/d1Sql'
import { isUniqueViolation } from './fkViolation'
import type { FixPlanStep } from './fixPlan'

export const FIX_PLAYBOOK = 'mcp-fix'
export const RUN_NOT_FOUND = 'Run not found'
export const RUN_FINISHED = 'This fix run is finished or cancelled; no more results can be added to it.'
/** Runs that still take reports: the engine's open statuses plus awaiting_detection (every step reported). */
export const REPORTABLE = ['pending', 'running', 'waiting_approval', 'awaiting_detection']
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

const snapshotOf = (planSteps: FixPlanStep[]) =>
  planSteps.map(s => ({ id: s.id, text: s.text, kind: s.kind, risk: s.risk, action_key: s.action_key }))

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

/** The open run for this advisory, created in 'running' when there is none. */
export async function startRun(db: DB, ctx: RunCtx): Promise<{ run_id: string }> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const run = await findRun(db, ctx.tenantId, ctx.advisoryId)
    if (run) return { run_id: run.run_id }
    const runId = newId()
    try {
      await db.batch([insertRun(db, ctx, runId, JSON.stringify(snapshotOf(ctx.planSteps)))] as unknown as Parameters<typeof db.batch>[0])
    } catch (err) {
      if (isUniqueViolation(err)) continue      // a concurrent creator won: re-read and reuse it
      throw err
    }
  }
  throw new Error('Could not start the fix run; try again.')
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

/** One statement: the primary key refuses a second row, RETURNING tells whether this call inserted. */
export async function issueGrantRow(db: DB, g: { runId: string; stepIndex: number; nonce: string; issuedAt: string; expiresAt: string }):
  Promise<{ ok: true } | { ok: false; reason: 'already_issued' }> {
  const inserted = await rows<{ nonce: string }>(db, sql`
    INSERT INTO solve_grants (run_id, step_index, nonce, issued_at, expires_at)
    VALUES (${g.runId}, ${g.stepIndex}, ${g.nonce}, ${g.issuedAt}, ${g.expiresAt})
    ON CONFLICT (run_id, step_index) DO NOTHING
    RETURNING nonce`)
  return inserted.length ? { ok: true } : { ok: false, reason: 'already_issued' }
}

export async function grantFor(db: DB, runId: string, stepIndex: number): Promise<GrantRow | null> {
  return (await row<GrantRow>(db, sql`
    SELECT run_id, step_index, nonce, issued_at, expires_at FROM solve_grants
    WHERE run_id = ${runId} AND step_index = ${stepIndex}`)) ?? null
}
