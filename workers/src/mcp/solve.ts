/**
 * mcp/solve.ts - the "Solve" tools for MCP clients: advisory fix plans built from the fixed
 * remediation catalog (lib/remediationCommands.ts). get_advisory_fix_plan only reads; report_fix_step_result
 * records evidence of a step on a playbook run and never touches the advisory. Every Solve tool
 * needs the per-tenant switch (lib/solveSwitch.ts) and advisory.update; loadSolveAdvisory is the shared gate.
 */
import { z } from 'zod'
import { and, eq } from 'drizzle-orm'
import { advisories, assets, events } from '../db/schema.d1'
import { decide } from '../lib/actions'
import { advScope } from './scope'
import { solveEnabled } from '../lib/solveSwitch'
import { deviceInfoFor } from '../services/advisory'
import type { AdvisoryContent, DeviceInfo } from '../lib/advisoryContent'
import type { Os } from '../lib/remediationCommands'
import { buildFixPlan } from '../lib/fixPlan'
import { isMalwareAlertDetails } from '../lib/advisoryKit'
import { OUTCOMES, recordStepResult } from '../lib/solveRuns'
import type { ToolContext, ToolDef } from './tools'

export const SOLVE_REQUIRES = 'advisory.update' as const
export const SOLVE_OFF = 'Solve is off for this company'
export const ADVISORY_NOT_FOUND = 'Advisory not found'
export const NO_FIX_STEPS = 'This advisory has no fix steps yet.'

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
  const [row] = await ctx.db.select({ a: advisories, details: events.details, asset: { id: assets.assetId, tenantId: assets.tenantId, inv: assets.endpointInventory } })
    .from(advisories)
    .innerJoin(events, eq(advisories.eventId, events.eventId))
    .innerJoin(assets, eq(events.assetId, assets.assetId))
    .where(and(eq(advisories.advisoryId, advisoryId.toLowerCase()), advScope(ctx), eq(assets.tenantId, ctx.tenantId)))
    .limit(1)
  if (!row) return { error: ADVISORY_NOT_FOUND }
  const saved = row.a.content as AdvisoryContent | null
  if (!saved || !Array.isArray(saved.steps)) return { error: NO_FIX_STEPS }
  // A malicious package is removed and investigated by a person: an advisory saved before that rule (with an
  // automatic upgrade step) offers nothing to run. Grants and the run snapshot both come through here.
  const content: AdvisoryContent = isMalwareAlertDetails(row.details as Record<string, unknown> | null)
    ? { ...saved, steps: saved.steps.map(({ action: _a, ...s }) => (s.kind === 'auto' ? { ...s, kind: 'manual' as const } : s)) }
    : saved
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
    const plan = buildFixPlan(found.content, found.os)
    if (!plan.steps.some(s => s.id === a.step_id)) return { error: 'That step is not in the current fix plan.' }
    return recordStepResult(ctx.db, {
      tenantId: found.tenantId, userId: ctx.user.userId, advisoryId: found.advisoryId, assetId: found.assetId, planSteps: plan.steps,
    }, { stepId: a.step_id, outcome: a.outcome, runId: a.run_id, note: a.note, source: 'mcp' })
  },
}

export const SOLVE_TOOLS: ToolDef[] = [getAdvisoryFixPlan, reportFixStepResult] as unknown as ToolDef[]
