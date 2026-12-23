/**
 * routes/solve.ts - /api/v1/solve: the dashboard's Solve panel. It starts an MCP fix run for an advisory, asks for a
 * signed grant per step (lib/solveGrant.ts), hands the grant to the engineer's local tool (tools/local-mcp), then
 * reports the result here. A result is evidence only: the advisory is never touched here; when every step has a
 * result the device's re-check is queued and detection decides.
 *
 * Every route: sign-in, advisory.update, the grant keys present (else 503), the tenant's Solve switch, then a
 * lookup scoped to the caller's tenant (another tenant's run or advisory answers "not found"). One grant per
 * (run, step): the row is stored before signing, so a second request is refused and never signed. A high-risk
 * step needs its action key typed back and a step-up (password and MFA code). After a reboot step the run waits
 * in 'awaiting_reconnect' until the engineer who started it resumes. Key material is never logged.
 */
import { Hono, type Context } from 'hono'
import { createMiddleware } from 'hono/factory'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { eq, sql } from 'drizzle-orm'
import type { AuthUser, Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb, type DB } from '../db/client'
import { users } from '../db/schema.d1'
import { row, rows } from '../db/d1Sql'
import { stepUp } from '../services/mfaStepUp'
import { audit } from '../services/audit'
import { solveEnabled } from '../lib/solveSwitch'
import { canonicalJson, signGrant, type Grant } from '../lib/solveGrant'
import { buildFixPlan, type FixPlan, type FixPlanStep } from '../lib/fixPlan'
import { REMEDIATION_ACTIONS, type RemediationActionKey } from '../lib/remediationCatalog'
import { ROUND1_ACTIONS, runsInProjectFolder } from '../lib/remediationCommands'
import {
  FIX_PLAYBOOK, OUTCOMES, REPORTABLE, RUN_FINISHED, RUN_NOT_FOUND, cancelSolveRun, grantFor, issueGrantRow, recordStepResult, startRun,
} from '../lib/solveRuns'
import { ADVISORY_NOT_FOUND, NO_FIX_STEPS, SOLVE_OFF, SOLVE_REQUIRES, loadSolveAdvisory, type SolveAdvisory } from '../mcp/solve'
import { queueRecheck } from '../playbooks/steps'

/** Test seams: the signer (a test counts signatures) and the grant store (a test acts right before it). */
export const solveDeps = { sign: signGrant, issue: issueGrantRow }

const app = new Hono<{ Bindings: Env }>()
type Ctx = Context<{ Bindings: Env }>

export const GRANT_TTL_MS = 5 * 60_000
const NOT_SET_UP = 'Solve is not set up on this server'
const NO_TENANT = 'Solve needs a company; none is selected.'
const RECONNECT = 'resume after reconnecting your local tool'
const NO_GRANT = 'no grant for this step'
const NO_AGENT = 'This device has no EagleEye agent, so Solve cannot tell which machine to fix. Install the agent on it first.'
const NO_HOSTNAME = 'The agent on this device has not reported its hostname yet, so Solve cannot tell which machine to fix.'
const PLAN_CHANGED = 'The fix plan changed since this run started. Cancel the run and start again.'
const NOT_LOCAL = 'This step is not run by the local tool. Do it by hand, then report it.'
const NOT_NEXT = 'Steps go in order: report the earlier steps first.'
const ALREADY_REPORTED = 'This step already has a result.'
const ALREADY_GRANTED = 'A grant was already issued for this step.'
const STEP_NOT_FOUND = 'Step not found'

// ── gate: keys, then the tenant switch (after sign-in and advisory.update) ──
const solveGate = createMiddleware<{ Bindings: Env }>(async (c, next) => {
  if (!c.env.SOLVE_GRANT_PRIVATE_KEY || !c.env.SOLVE_GRANT_PUBLIC_KEY) return c.json({ detail: NOT_SET_UP }, 503)
  const user = c.get('user')
  if (!user.tenantId) return c.json({ detail: NO_TENANT }, 403)
  if (!(await solveEnabled(getDb(c.env), user.tenantId))) return c.json({ detail: SOLVE_OFF }, 403)
  await next()
})
app.use('*', authMiddleware, requireAction(SOLVE_REQUIRES), solveGate)

const runParam = z.object({ runId: z.string().uuid() })
const stepParam = z.object({ runId: z.string().uuid(), stepId: z.string().trim().min(1).max(100) })
const grantBody = z.object({
  password: z.string().max(256).optional(),
  code: z.string().max(64).optional(),
  confirm_name: z.string().max(100).optional(),
})
const resultBody = z.object({ outcome: z.enum(OUTCOMES), note: z.string().max(300).optional() })

// ── helpers ─────────────────────────────────────────────────────────
const tenantOf = (u: AuthUser) => u.tenantId as string   // solveGate refused a user without one

function toolCtx(c: Ctx) {
  const u = c.get('user')
  return { db: getDb(c.env), env: c.env, user: { userId: u.userId, role: u.role, tenantId: u.tenantId, actions: u.actions }, tenantId: u.tenantId }
}

/** The advisory gate's refusal as an HTTP answer. */
function refuse(c: Ctx, error: string) {
  if (error === ADVISORY_NOT_FOUND) return c.json({ detail: ADVISORY_NOT_FOUND }, 404)
  if (error === SOLVE_OFF) return c.json({ detail: SOLVE_OFF }, 403)
  if (/permission|company/i.test(error)) return c.json({ detail: error }, 403)
  return c.json({ detail: error }, 409)
}

const RISK_ORDER: readonly FixPlanStep['risk'][] = ['low', 'medium', 'high']
const rank = (r: unknown) => RISK_ORDER.indexOf(r as FixPlanStep['risk'])

/**
 * Catalog risk is the floor: a high-risk action stays high whatever the advisory text says. The highest of the
 * step's risk, the run snapshot's risk for it (what the engineer saw at the start) and the catalog risk of its action;
 * an unknown risk value counts as high.
 */
function riskOf(s: FixPlanStep, snapshotRisk?: unknown): FixPlanStep['risk'] {
  const def = s.action_key && Object.hasOwn(REMEDIATION_ACTIONS, s.action_key) ? REMEDIATION_ACTIONS[s.action_key as RemediationActionKey] : null
  const seen = [s.risk, ...(snapshotRisk === undefined ? [] : [snapshotRisk]), ...(def ? [def.risk] : [])]
  if (seen.some(r => rank(r) < 0)) return 'high'
  return RISK_ORDER[Math.max(...seen.map(rank))]!
}

/**
 * Run by the local tool: a round-1 action the device's OS has a command for (fixPlan gives a command only then), and
 * not a package step that acts on a project folder (npm, pip ...): the engineer runs those by hand in the right folder.
 */
const isLocal = (s: FixPlanStep) =>
  s.kind === 'auto' && s.command !== null && !!s.action_key && (ROUND1_ACTIONS as readonly string[]).includes(s.action_key) &&
  !runsInProjectFolder(s.action_key, s.params)

/** The machine a grant names: the advisory's asset hostname and the live agent installed on it. */
async function targetOf(db: DB, tenantId: string, assetId: string): Promise<Grant['target'] | { error: string }> {
  const t = await row<{ hostname: string | null; agent_id: string | null }>(db, sql`
    SELECT a.hostname,
      (SELECT g.agent_id FROM agents g WHERE g.host_asset_id = a.asset_id AND g.tenant_id = a.tenant_id AND g.retired_at IS NULL
       ORDER BY g.last_heartbeat DESC NULLS LAST LIMIT 1) AS agent_id
    FROM assets a WHERE a.asset_id = ${assetId} AND a.tenant_id = ${tenantId}`)
  if (!t?.agent_id) return { error: NO_AGENT }
  if (!t.hostname?.trim()) return { error: NO_HOSTNAME }
  return { hostname: t.hostname.trim(), agent_id: t.agent_id }
}

interface RunRow { run_id: string; tenant_id: string; status: string; event_id: string | null; target_id: string; started_by: string | null; steps_snapshot: unknown }

async function runOf(db: DB, tenantId: string, runId: string): Promise<RunRow | undefined> {
  return row<RunRow>(db, sql`
    SELECT run_id, tenant_id, status, event_id, target_id, started_by, steps_snapshot FROM playbook_runs
    WHERE run_id = ${runId} AND tenant_id = ${tenantId} AND playbook_id = ${FIX_PLAYBOOK}`, { steps_snapshot: 'json' })
}

/**
 * The run's snapshot must still be the advisory's current plan: same step ids, action keys, params, text, kind and
 * risk, same order. Step ids are positional and an advisory is regenerated in place, so params decide what a grant
 * may sign, and risk decides whether it needs the step-up (G2: a regeneration must not lower it). A snapshot without
 * params, kind or risk (a run started before they were compared) counts as changed.
 */
function sameSteps(snapshot: unknown, plan: FixPlan): boolean {
  if (!Array.isArray(snapshot) || snapshot.length !== plan.steps.length) return false
  return snapshot.every((s: { id?: string; text?: string; kind?: string; risk?: string; action_key?: string | null; params?: unknown }, i) => {
    const p = plan.steps[i]!
    return !!s && typeof s === 'object' && Object.hasOwn(s, 'params') && Object.hasOwn(s, 'kind') && Object.hasOwn(s, 'risk') &&
      s.id === p.id && s.text === p.text && s.kind === p.kind && s.risk === p.risk && (s.action_key ?? null) === p.action_key &&
      canonicalJson(s.params ?? null) === canonicalJson(p.params ?? null)
  })
}

/** Step indexes that already have a result, and the first one that does not. */
async function progress(db: DB, runId: string, total: number) {
  const done = new Set((await rows<{ step_index: number }>(db, sql`
    SELECT step_index FROM playbook_run_steps WHERE run_id = ${runId}`)).map(r => Number(r.step_index)))
  let next = 0
  while (next < total && done.has(next)) next++
  return { done, next }
}

/** Why the conditional grant store found the run not open, from a fresh read: switch off, reboot wait, or finished. */
async function notOpen(c: Ctx, db: DB, runId: string) {
  const now = await row<{ status: string; on: number | null }>(db, sql`
    SELECT r.status, t.solve_enabled AS "on" FROM playbook_runs r LEFT JOIN tenants t ON t.tenant_id = r.tenant_id
    WHERE r.run_id = ${runId}`)
  if (!now) return c.json({ detail: RUN_NOT_FOUND }, 404)
  if (!now.on) return c.json({ detail: SOLVE_OFF }, 403)
  if (now.status === 'awaiting_reconnect') return c.json({ detail: RECONNECT }, 409)
  return c.json({ detail: RUN_FINISHED }, 409)
}

/** Run, advisory and plan for a step route, every lookup scoped to the caller's tenant. */
async function stepContext(c: Ctx, runId: string, stepId: string):
  Promise<Response | { db: DB; run: RunRow; found: SolveAdvisory; plan: FixPlan; index: number; step: FixPlanStep }> {
  const db = getDb(c.env)
  const run = await runOf(db, tenantOf(c.get('user')), runId)
  if (!run) return c.json({ detail: RUN_NOT_FOUND }, 404)
  const found = await loadSolveAdvisory(toolCtx(c), run.target_id)
  if ('error' in found) return found.error === ADVISORY_NOT_FOUND ? c.json({ detail: RUN_NOT_FOUND }, 404) : refuse(c, found.error)
  const plan = buildFixPlan(found.content, found.os)
  const index = plan.steps.findIndex(s => s.id === stepId)
  if (index < 0 || !Array.isArray(run.steps_snapshot) || !(run.steps_snapshot as { id: string }[]).some(s => s.id === stepId)) {
    return c.json({ detail: STEP_NOT_FOUND }, 404)
  }
  if (!sameSteps(run.steps_snapshot, plan)) return c.json({ detail: PLAN_CHANGED }, 409)
  return { db, run, found, plan, index, step: plan.steps[index]! }
}

// ── GET /public-key ─────────────────────────────────────────────────
app.get('/public-key', (c) => c.json({ public_key_pem: c.env.SOLVE_GRANT_PUBLIC_KEY, catalog_version: 1 }))

// ── POST /advisories/:advisoryId/runs ───────────────────────────────
app.post('/advisories/:advisoryId/runs', async (c) => {
  const user = c.get('user')
  const db = getDb(c.env)
  const found = await loadSolveAdvisory(toolCtx(c), c.req.param('advisoryId'))
  if ('error' in found) return refuse(c, found.error)
  const plan = buildFixPlan(found.content, found.os)
  if (!plan.steps.length) return c.json({ detail: NO_FIX_STEPS }, 409)
  const target = await targetOf(db, found.tenantId, found.assetId)
  if ('error' in target) return c.json({ detail: target.error }, 409)

  const { run_id } = await startRun(db, {
    tenantId: found.tenantId, userId: user.userId, advisoryId: found.advisoryId, assetId: found.assetId, planSteps: plan.steps,
  })
  const run = await runOf(db, found.tenantId, run_id)
  if (!run || !sameSteps(run.steps_snapshot, plan)) return c.json({ detail: PLAN_CHANGED, run_id }, 409)
  const results = new Map((await rows<{ step_index: number; status: string }>(db, sql`
    SELECT step_index, status FROM playbook_run_steps WHERE run_id = ${run_id}`)).map(r => [Number(r.step_index), r.status]))
  return c.json({
    run_id,
    run_status: run.status,
    steps: plan.steps.map((s, i) => ({
      step_id: s.id, text: s.text, kind: s.kind, risk: riskOf(s), rollback: s.rollback, reboot: s.needs_reboot,
      action_key: s.action_key, params: s.params, reason: s.reason, local: isLocal(s), result: results.get(i) ?? null,
    })),
    target,
    os: found.os,
  })
})

// ── POST /runs/:runId/steps/:stepId/grant ───────────────────────────
app.post('/runs/:runId/steps/:stepId/grant', zValidator('param', stepParam), zValidator('json', grantBody), async (c) => {
  const user = c.get('user')
  const { runId, stepId } = c.req.valid('param')
  const body = c.req.valid('json')
  const ctx = await stepContext(c, runId, stepId)
  if (ctx instanceof Response) return ctx
  const { db, run, found, plan, index, step } = ctx

  if (run.status === 'awaiting_reconnect') return c.json({ detail: RECONNECT }, 409)
  if (run.status !== 'running') return c.json({ detail: RUN_FINISHED }, 409)
  const { done, next } = await progress(db, run.run_id, plan.steps.length)
  if (done.has(index)) return c.json({ detail: ALREADY_REPORTED }, 409)
  if (index !== next) return c.json({ detail: NOT_NEXT }, 409)
  if (!isLocal(step)) return c.json({ detail: NOT_LOCAL }, 409)
  // checked before the step-up, so a repeat never uses up an MFA code (issueGrantRow below still decides)
  if (await grantFor(db, run.run_id, index)) return c.json({ detail: ALREADY_GRANTED }, 409)
  const target = await targetOf(db, found.tenantId, found.assetId)
  if ('error' in target) return c.json({ detail: target.error }, 409)

  // sameSteps (stepContext) already matched the snapshot's risk; it is read here too so the step-up never rests on
  // the current plan alone
  const seen = (run.steps_snapshot as { id?: string; risk?: unknown }[]).find(s => s?.id === step.id)
  if (riskOf(step, seen?.risk ?? 'high') === 'high') {
    if (body.confirm_name !== step.action_key) {
      return c.json({ detail: `This is a high-risk step. Type its action name, ${step.action_key}, to confirm it.` }, 400)
    }
    const [me] = await db.select().from(users).where(eq(users.userId, user.userId)).limit(1)
    if (!me) return c.json({ detail: 'User not found' }, 404)
    const refused = await stepUp(c, db, me, { password: body.password, code: body.code })
    if (refused) return refused
  }

  const issued = new Date()
  const grant: Grant = {
    run_id: run.run_id, step_id: step.id, action_key: step.action_key!, params: step.params ?? {}, target,
    catalog_version: 1, issued_at: issued.toISOString(), expires_at: new Date(issued.getTime() + GRANT_TTL_MS).toISOString(),
    nonce: crypto.randomUUID(),
  }
  // stored before signing, and only while the run is still running with Solve on (re-checked in the INSERT itself:
  // the reads above may be stale, the step-up takes time). One request gets the row; nothing else is ever signed.
  const stored = await solveDeps.issue(db, { runId: run.run_id, stepIndex: index, nonce: grant.nonce, issuedAt: grant.issued_at, expiresAt: grant.expires_at })
  if (!stored.ok) return stored.reason === 'already_issued' ? c.json({ detail: ALREADY_GRANTED }, 409) : notOpen(c, db, run.run_id)
  let token: string
  try {
    token = await solveDeps.sign(grant, c.env.SOLVE_GRANT_PRIVATE_KEY!)
  } catch {
    // never the error itself: it could quote the key. The row goes, so the step can be granted once it is fixed.
    console.error('[solve] grant signing failed: check SOLVE_GRANT_PRIVATE_KEY')
    await db.run(sql`DELETE FROM solve_grants WHERE run_id = ${run.run_id} AND step_index = ${index} AND nonce = ${grant.nonce}`)
    return c.json({ detail: 'Solve is not set up correctly on this server' }, 503)
  }
  await audit(db, c, {
    userId: user.userId, tenantId: found.tenantId, actionType: 'solve.grant_issued', targetEntity: found.advisoryId,
    newState: { run_id: run.run_id, step_id: step.id, action_key: step.action_key },
  })
  return c.json({ grant: token })
})

// ── POST /runs/:runId/steps/:stepId/result ──────────────────────────
app.post('/runs/:runId/steps/:stepId/result', zValidator('param', stepParam), zValidator('json', resultBody), async (c) => {
  const user = c.get('user')
  const { runId, stepId } = c.req.valid('param')
  const { outcome, note } = c.req.valid('json')
  const ctx = await stepContext(c, runId, stepId)
  if (ctx instanceof Response) return ctx
  const { db, run, found, plan, index, step } = ctx

  if (run.status === 'awaiting_reconnect') return c.json({ detail: RECONNECT }, 409)
  if (!REPORTABLE.includes(run.status)) return c.json({ detail: RUN_FINISHED }, 409)
  const { done, next } = await progress(db, run.run_id, plan.steps.length)
  if (!done.has(index)) {
    if (index !== next) return c.json({ detail: NOT_NEXT }, 409)
    // a local step ran only with a grant; skipping it (left unticked) needs none. Manual steps never have one.
    if (isLocal(step) && outcome !== 'skipped' && !(await grantFor(db, run.run_id, index))) return c.json({ detail: NO_GRANT }, 409)
  }

  const r = await recordStepResult(db, {
    tenantId: found.tenantId, userId: user.userId, advisoryId: found.advisoryId, assetId: found.assetId, planSteps: plan.steps,
  }, { stepId, outcome, runId: run.run_id, note, source: 'local' })
  if ('error' in r) return c.json({ detail: r.error }, r.error === RUN_NOT_FOUND ? 404 : 409)
  // a reboot step reported done has already put the run in 'awaiting_reconnect', in the same write (recordStepResult)
  const status = (await row<{ status: string }>(db, sql`SELECT status FROM playbook_runs WHERE run_id = ${run.run_id}`))?.status ?? run.status

  let recheck: { queued: boolean; reason?: string } | undefined
  if (r.recorded && status === 'awaiting_detection') {
    // best effort: the result is saved whatever happens here; detection decides, the advisory is never touched
    try {
      const o = await queueRecheck(db, { run_id: run.run_id, tenant_id: found.tenantId, event_id: run.event_id }, Date.now())
      recheck = o.kind === 'fail' ? { queued: false, reason: o.reason } : { queued: true }
      if (o.kind === 'fail') console.warn(`[solve] re-check not queued for run ${run.run_id}: ${o.reason}`)
    } catch (err) {
      console.error(`[solve] re-check not queued for run ${run.run_id}:`, err instanceof Error ? err.message.slice(0, 200) : 'error')
      recheck = { queued: false, reason: 'The re-check could not be queued; the next scan of the device will show whether the problem is gone.' }
    }
  }
  return c.json({ run_id: r.run_id, step_id: r.step_id, outcome: r.outcome, recorded: r.recorded, run_status: status, ...(recheck ? { recheck } : {}) })
})

// ── POST /runs/:runId/cancel ────────────────────────────────────────
app.post('/runs/:runId/cancel', zValidator('param', runParam), async (c) => {
  const user = c.get('user')
  const db = getDb(c.env)
  // the same scope as grant and result: the run's advisory must be one the caller can see
  const run = await runOf(db, tenantOf(user), c.req.valid('param').runId)
  if (!run) return c.json({ detail: RUN_NOT_FOUND }, 404)
  const found = await loadSolveAdvisory(toolCtx(c), run.target_id)
  // only "not found" stops a cancel; an advisory whose fix steps went away can still have its run cancelled
  if ('error' in found && found.error !== NO_FIX_STEPS) {
    return found.error === ADVISORY_NOT_FOUND ? c.json({ detail: RUN_NOT_FOUND }, 404) : refuse(c, found.error)
  }
  const r = await cancelSolveRun(db, { tenantId: tenantOf(user), userId: user.userId, runId: run.run_id })
  if (r === 'not_found') return c.json({ detail: RUN_NOT_FOUND }, 404)
  if (r === 'finished') return c.json({ detail: 'This run has already finished.' }, 409)
  return c.json({ ok: true, run_status: 'cancelled' })
})

// ── POST /runs/:runId/resume (only from a reboot wait, only by the engineer who started the run) ──
app.post('/runs/:runId/resume', zValidator('param', runParam), async (c) => {
  const user = c.get('user')
  const db = getDb(c.env)
  const run = await runOf(db, tenantOf(user), c.req.valid('param').runId)
  if (!run) return c.json({ detail: RUN_NOT_FOUND }, 404)
  if (run.started_by !== user.userId) return c.json({ detail: 'Only the engineer who started this run can resume it.' }, 403)
  const resumed = await rows<{ run_id: string }>(db, sql`
    UPDATE playbook_runs SET status = 'running', updated_at = ${new Date().toISOString()}
    WHERE run_id = ${run.run_id} AND tenant_id = ${run.tenant_id} AND status = 'awaiting_reconnect'
    RETURNING run_id`)
  if (!resumed.length) return c.json({ detail: 'This run is not waiting for a reconnect.' }, 409)
  return c.json({ ok: true, run_status: 'running' })
})

export default app
