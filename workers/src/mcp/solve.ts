/**
 * mcp/solve.ts - the "Solve" tools for MCP clients: advisory fix plans built from the fixed
 * remediation catalog (lib/remediationCommands.ts). get_advisory_fix_plan only reads; report_fix_step_result
 * records evidence of a step on a playbook run and never touches the advisory. Every Solve tool
 * needs the per-tenant switch (lib/solveSwitch.ts) and advisory.update; loadSolveAdvisory is the shared gate.
 */
import { z } from 'zod'
import { and, eq, sql } from 'drizzle-orm'
import { advisories, assets, events } from '../db/schema.d1'
import { decide } from '../lib/actions'
import { advScope } from './scope'
import { solveEnabled } from '../lib/solveSwitch'
import { deviceInfoFor } from '../services/advisory'
import type { AdvisoryContent, DeviceInfo } from '../lib/advisoryContent'
import type { Os } from '../lib/remediationCommands'
import { buildFixPlan } from '../lib/fixPlan'
import { NOW_ISO, jsonList, newId, rawStatement, row } from '../db/d1Sql'
import { isUniqueViolation } from '../lib/fkViolation'
import type { ToolContext, ToolDef } from './tools'

export const SOLVE_REQUIRES = 'advisory.update' as const
export const SOLVE_OFF = 'Solve is off for this company'
export const ADVISORY_NOT_FOUND = 'Advisory not found'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** The OS from the agent's own inventory report only. A scan's guess is not used: unknown stays unknown. */
export function osOfAsset(endpointInventory: unknown): Os {
  const inv = (endpointInventory ?? {}) as Record<string, unknown>
  const name = String(((inv.os ?? {}) as Record<string, unknown>).name ?? '')
  const win = /windows/i.test(name)
  const linux = /linux|ubuntu|debian|centos|red ?hat|rhel|fedora|alpine|suse|rocky|alma|amazon|oracle/i.test(name)
  // both or neither: do not guess
  return win && !linux ? 'windows' : linux && !win ? 'linux' : 'unknown'
}

export interface SolveAdvisory {
  advisoryId: string; tenantId: string; assetId: string; status: string
  content: AdvisoryContent; device: DeviceInfo; os: Os
}

/**
 * The gate every Solve tool passes: permission, the tenant's Solve switch (checked first, so an off
 * tenant learns nothing about advisories), then the advisory in the user's scope. A missing id, a bad id,
 * another company's advisory and one the scope hides all give the same ADVISORY_NOT_FOUND.
 */
export async function loadSolveAdvisory(ctx: ToolContext, advisoryId: string): Promise<{ error: string } | SolveAdvisory> {
  if (!decide(ctx.user, SOLVE_REQUIRES).ok) return { error: 'You do not have permission to use Solve.' }
  if (!ctx.tenantId) return { error: 'Solve needs a company; none is selected.' }
  if (!(await solveEnabled(ctx.db, ctx.tenantId))) return { error: SOLVE_OFF }
  if (!UUID.test(advisoryId)) return { error: ADVISORY_NOT_FOUND }
  const [row] = await ctx.db.select({ a: advisories, asset: { id: assets.assetId, tenantId: assets.tenantId, inv: assets.endpointInventory } })
    .from(advisories)
    .innerJoin(events, eq(advisories.eventId, events.eventId))
    .innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(eq(advisories.advisoryId, advisoryId.toLowerCase()), advScope(ctx), eq(assets.tenantId, ctx.tenantId)))
    .limit(1)
  if (!row) return { error: ADVISORY_NOT_FOUND }
  const content = row.a.content as AdvisoryContent | null
  if (!content || !Array.isArray(content.steps)) return { error: 'This advisory has no fix steps yet.' }
  return {
    advisoryId: row.a.advisoryId, tenantId: ctx.tenantId, assetId: row.asset.id, status: row.a.status,
    content, device: await deviceInfoFor(ctx.db, row.asset.id), os: osOfAsset(row.asset.inv),
  }
}

const getAdvisoryFixPlan: ToolDef<{ advisory_id: z.ZodString }> = {
  name: 'get_advisory_fix_plan',
  title: 'Advisory fix plan',
  description: 'The fix plan for one advisory: its steps, each with the exact command (PowerShell on Windows, shell on Linux) and rollback from the fixed EagleEye catalog, or why it is a manual or external step. Read only; it runs nothing. Needs the Solve switch on for the company and the advisory.update permission. Pass the full advisory_id.',
  input: { advisory_id: z.string().trim().max(36).describe('full advisory_id (uuid) from list_advisories') },
  access: 'analyst',
  requires: SOLVE_REQUIRES,
  async run(ctx, a) {
    const found = await loadSolveAdvisory(ctx, a.advisory_id)
    if ('error' in found) return { error: found.error }
    return { advisory_id: found.advisoryId, status: found.status, os: found.os, ...buildFixPlan(found.content, found.os) }
  },
}

// ── report_fix_step_result ─────────────────────────────────────────
const FIX_PLAYBOOK = 'mcp-fix'
const RUN_NOT_FOUND = 'Run not found'
const RUN_FINISHED = 'This fix run is finished or cancelled; no more results can be added to it.'
/** Runs that still take reports: the engine's open statuses plus awaiting_detection (every step reported). */
const REPORTABLE = ['pending', 'running', 'waiting_approval', 'awaiting_detection']
/** Step status strings are the engine's own ('done', 'failed', 'skipped'); the outcome is stored as the status. */
const OUTCOMES = ['done', 'failed', 'skipped'] as const
type Outcome = (typeof OUTCOMES)[number]

interface RunRow { run_id: string; status: string; steps_snapshot: unknown }

async function findRun(db: ToolContext['db'], tenantId: string, advisoryId: string, runId?: string): Promise<RunRow | undefined> {
  return row<RunRow>(db, sql`
    SELECT run_id, status, steps_snapshot FROM playbook_runs
    WHERE tenant_id = ${tenantId} AND playbook_id = ${FIX_PLAYBOOK} AND target_type = 'advisory' AND target_id = ${advisoryId}
      AND status IN ${jsonList(REPORTABLE)} ${runId ? sql`AND run_id = ${runId}` : sql``}
    ORDER BY started_at DESC LIMIT 1`, { steps_snapshot: 'json' })
}

const reportFixStepResult: ToolDef<{
  advisory_id: z.ZodString; step_id: z.ZodString; outcome: z.ZodEnum<['done', 'failed', 'skipped']>
  run_id: z.ZodOptional<z.ZodString>; note: z.ZodOptional<z.ZodString>
}> = {
  name: 'report_fix_step_result',
  title: 'Report a fix step result',
  description: 'Record what happened to one step of an advisory fix plan (done, failed or skipped), with an optional short note (max 300 characters; do not paste command output or secrets). Evidence only: it never changes or closes the advisory, and the first result for a step wins (a repeat returns recorded false). Needs the Solve switch on for the company and the advisory.update permission. Pass the full advisory_id and the step id from get_advisory_fix_plan.',
  input: {
    advisory_id: z.string().trim().max(36).describe('full advisory_id (uuid)'),
    step_id: z.string().trim().min(1).max(100).describe('step id from get_advisory_fix_plan'),
    outcome: z.enum(OUTCOMES),
    run_id: z.string().trim().max(36).optional().describe('run_id from an earlier report; omit to use or start the run for this advisory'),
    note: z.string().max(300).optional(),
  },
  access: 'analyst',
  requires: SOLVE_REQUIRES,
  async run(ctx, a) {
    const found = await loadSolveAdvisory(ctx, a.advisory_id)
    if ('error' in found) return { error: found.error }
    const { db } = ctx
    const plan = buildFixPlan(found.content, found.os)
    const planStep = plan.steps.find(s => s.id === a.step_id)
    if (!planStep) return { error: 'That step is not in the current fix plan.' }
    const outcome: Outcome = a.outcome
    const note = a.note ? a.note.slice(0, 300) : undefined

    for (let attempt = 0; attempt < 3; attempt++) {
      let run = await findRun(db, found.tenantId, found.advisoryId, a.run_id)
      if (a.run_id && !run) {
        const closed = await row<{ run_id: string }>(db, sql`
          SELECT run_id FROM playbook_runs WHERE run_id = ${a.run_id} AND tenant_id = ${found.tenantId}
            AND playbook_id = ${FIX_PLAYBOOK} AND target_type = 'advisory' AND target_id = ${found.advisoryId}`)
        return { error: closed ? RUN_FINISHED : RUN_NOT_FOUND }
      }
      const creating = !run
      const runId = run?.run_id ?? newId()
      const snapshot = (run?.steps_snapshot ?? plan.steps.map(s => ({ id: s.id, text: s.text, kind: s.kind, risk: s.risk, action_key: s.action_key }))) as { id: string }[]
      const stepIndex = Array.isArray(snapshot) ? snapshot.findIndex(s => s.id === a.step_id) : -1
      if (stepIndex < 0) return { error: 'That step is not part of this run; start from the current fix plan.' }

      const reportId = newId()
      const at = new Date().toISOString()
      const snapshotJson = JSON.stringify(snapshot)
      const reported = sql`EXISTS (SELECT 1 FROM playbook_run_steps WHERE run_id = ${runId} AND step_index = ${stepIndex}
        AND json_extract(output, '$.report_id') = ${reportId})`
      const output = JSON.stringify({ report_id: reportId, step_id: a.step_id, outcome, ...(note ? { note } : {}), reported_at: at })
      try {
        await db.batch([
          // only when there is no reusable run (a concurrent creator makes the unique index refuse this; then we re-read)
          ...(creating ? [rawStatement(db, sql`
            INSERT INTO playbook_runs (run_id, tenant_id, playbook_id, playbook_name, steps_snapshot, target_type, target_id,
                                       event_id, asset_id, status, started_by)
            SELECT ${runId}, ${found.tenantId}, ${FIX_PLAYBOOK}, 'Advisory fix (MCP)', ${snapshotJson}, 'advisory', ${found.advisoryId},
                   (SELECT event_id FROM advisories WHERE advisory_id = ${found.advisoryId}), ${found.assetId}, 'running', ${ctx.user.userId}
            WHERE NOT EXISTS (SELECT 1 FROM playbook_runs WHERE tenant_id = ${found.tenantId} AND playbook_id = ${FIX_PLAYBOOK}
                              AND target_type = 'advisory' AND target_id = ${found.advisoryId} AND status IN ${jsonList(REPORTABLE)})`)] : []),
          rawStatement(db, sql`
            INSERT INTO playbook_run_steps (run_id, step_index, kind, name, status, output, started_at, finished_at, updated_at)
            SELECT ${runId}, ${stepIndex}, ${planStep.kind}, ${planStep.text.slice(0, 200)}, ${outcome}, ${output}, ${at}, ${at}, ${at}
            WHERE EXISTS (SELECT 1 FROM playbook_runs WHERE run_id = ${runId} AND tenant_id = ${found.tenantId}
                          AND playbook_id = ${FIX_PLAYBOOK} AND target_id = ${found.advisoryId} AND status IN ${jsonList(REPORTABLE)})
            ON CONFLICT (run_id, step_index) DO NOTHING`),
          // no command output, no note: who, what, which step, which outcome
          rawStatement(db, sql`
            INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
            SELECT ${ctx.user.userId}, ${found.tenantId}, 'solve.fix_step_reported', ${found.advisoryId}, NULL,
                   ${JSON.stringify({ run_id: runId, step_id: a.step_id, action_key: planStep.action_key, outcome })}
            WHERE ${reported}`),
          // every step of the run has a result: wait for detection. The advisory itself is never touched.
          rawStatement(db, sql`
            UPDATE playbook_runs SET status = 'awaiting_detection', updated_at = ${NOW_ISO}
            WHERE run_id = ${runId} AND tenant_id = ${found.tenantId} AND status = 'running' AND ${reported}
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
      return { run_id: runId, step_id: a.step_id, outcome: stored.status, recorded: mine }
    }
    return { error: 'Could not record the result; try again.' }
  },
}


export const SOLVE_TOOLS: ToolDef[] = [getAdvisoryFixPlan, reportFixStepResult] as unknown as ToolDef[]
