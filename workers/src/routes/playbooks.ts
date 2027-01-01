/**
 * routes/playbooks.ts — verification playbook runs started from an advisory (/api/v1/playbooks).
 *
 * Reading needs advisory.view (the Platform Superadmin reads every tenant's runs). Starting,
 * approving, rejecting and cancelling need advisory.generate inside the caller's own tenant, so the
 * Platform Superadmin can never do them (its write actions are refused by decide()). Approving also
 * needs step-up: the caller's password and a fresh MFA code (services/mfaStepUp.ts).
 */
import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { eq, sql, type SQL } from 'drizzle-orm'
import type { AuthUser, Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb, type DB } from '../db/client'
import { users } from '../db/schema.d1'
import { inJson, row, rows } from '../db/d1Sql'
import { stepUp } from '../services/mfaStepUp'
import { approveGate, cancelRun, nudgeStalledRuns, rejectGate, startRun, type Caller, type Result } from '../playbooks/engine'
import { rejectSchema, startRunSchema } from '../playbooks/logic'
import { approveBodySchema, runsQuerySchema, stepIndexParam, toRunView, type RunIn } from '../playbooks/http'
import { STATS_DAYS, playbookStats } from '../playbooks/stats'

const app = new Hono<{ Bindings: Env }>()

const NOT_SET_UP = 'Playbooks are not set up on this server.'
const NO_TENANT = 'Playbooks run inside a company account.'
const runIdParam = z.object({ runId: z.string().uuid() })
const stepParams = z.object({ runId: z.string().uuid(), index: stepIndexParam })

const caller = (u: AuthUser): Caller => ({ userId: u.userId, role: u.role, tenantId: u.tenantId ?? null })

/** Tenant users see their own tenant's runs; the Platform Superadmin sees all. */
function scope(u: AuthUser): SQL | null {
  if (u.role === 'superadmin') return sql`1 = 1`
  return u.tenantId ? sql`r.tenant_id = ${u.tenantId}` : null
}

async function loadRuns(db: DB, filter: SQL, limit: number) {
  const runs = await rows<RunIn>(db, sql`
    SELECT r.run_id, r.playbook_id, r.playbook_name, r.target_id, r.status, r.outcome, r.error, r.current_step,
           r.started_at, r.completed_at, u.username AS started_by_name, r.auto_started, r.resurfaced_at,
           json_array_length(r.steps_snapshot) AS steps_total
    FROM playbook_runs r LEFT JOIN users u ON u.user_id = r.started_by
    WHERE ${filter}
    ORDER BY r.started_at DESC
    LIMIT ${limit}`)
  if (!runs.length) return []
  const steps = await rows<NonNullable<RunIn['steps']>[number] & { run_id: string }>(db, sql`
    SELECT s.run_id, s.step_index, s.kind, s.name, s.status, s.output,
           au.username AS approval_by_name, s.approval_at, s.approval_note, s.started_at, s.finished_at
    FROM playbook_run_steps s LEFT JOIN users au ON au.user_id = s.approval_by
    WHERE ${inJson(sql`s.run_id`, runs.map(r => r.run_id))}
    ORDER BY s.step_index`, { output: 'json' })
  return runs.map(r => toRunView({ ...r, steps: steps.filter(s => s.run_id === r.run_id) }))
}

/** After answering, re-send any shown run whose step stalled (a lost queue message). Never fails the read. */
function nudge(c: { env: Env; executionCtx: ExecutionContext }, db: DB, runs: { run_id: string; status: string }[]) {
  const live = runs.filter(r => r.status === 'running').map(r => r.run_id)
  if (!live.length || !c.env.PLAYBOOK_QUEUE) return
  const queue = c.env.PLAYBOOK_QUEUE
  try {
    c.executionCtx.waitUntil(nudgeStalledRuns(db, queue, live).catch(err => console.error('[playbook] nudge failed:', err instanceof Error ? err.message : String(err))))
  } catch { /* no execution context */ }
}

function refusal(c: { json: (b: unknown, s: 400 | 403 | 404 | 409 | 429) => Response }, r: Exclude<Result, { ok: true }>) {
  return c.json({ detail: r.error, ...(r.runId ? { run_id: r.runId } : {}) }, r.status)
}

// ── GET /runs?advisory_id= ────────────────────────────────────────
app.get('/runs', authMiddleware, requireAction('advisory.view'), zValidator('query', runsQuerySchema), async (c) => {
  const user = c.get('user')
  const s = scope(user)
  if (!s) return c.json({ detail: NO_TENANT }, 403)
  const q = c.req.valid('query')
  const filter = q.advisory_id ? sql`${s} AND r.target_type = 'advisory' AND r.target_id = ${q.advisory_id}` : s
  const db = getDb(c.env)
  const runs = await loadRuns(db, filter, q.limit)
  nudge(c, db, runs)
  // available: verification playbooks can start here (a queue is bound). Lets the panel hide "Verify fix" otherwise.
  return c.json({ runs, available: !!c.env.PLAYBOOK_QUEUE })
})

// ── GET /stats?days=30|90 ─────────────────────────────────────────
// How well each fix check worked (playbooks/stats.ts): the caller's organisation; the Platform Superadmin gets totals
// across organisations, no organisation named.
const statsQuery = z.object({ days: z.enum(STATS_DAYS.map(String) as [string, ...string[]]).default('30') })
app.get('/stats', authMiddleware, requireAction('advisory.view'), zValidator('query', statsQuery), async (c) => {
  const user = c.get('user')
  if (user.role !== 'superadmin' && !user.tenantId) return c.json({ detail: NO_TENANT }, 403)
  const days = Number(c.req.valid('query').days) as 30 | 90
  const playbooks = await playbookStats(getDb(c.env), { tenantId: user.role === 'superadmin' ? null : user.tenantId! }, days)
  return c.json({ days, playbooks })
})

// ── GET /runs/:runId ──────────────────────────────────────────────
app.get('/runs/:runId', authMiddleware, requireAction('advisory.view'), zValidator('param', runIdParam), async (c) => {
  const user = c.get('user')
  const s = scope(user)
  if (!s) return c.json({ detail: NO_TENANT }, 403)
  const db = getDb(c.env)
  const [run] = await loadRuns(db, sql`${s} AND r.run_id = ${c.req.valid('param').runId}`, 1)
  if (!run) return c.json({ detail: 'Run not found' }, 404)
  nudge(c, db, [run])
  return c.json(run)
})

// ── POST /runs { advisory_id, context? } ──────────────────────────
app.post('/runs', authMiddleware, requireAction('advisory.generate'), zValidator('json', startRunSchema), async (c) => {
  const user = c.get('user')
  if (!user.tenantId) return c.json({ detail: NO_TENANT }, 403)
  if (!c.env.PLAYBOOK_QUEUE) return c.json({ detail: NOT_SET_UP }, 503)
  const r = await startRun(getDb(c.env), c.env.PLAYBOOK_QUEUE, caller(user), c.req.valid('json'))
  return r.ok ? c.json({ run_id: r.runId }, 201) : refusal(c, r)
})

// ── POST /runs/:runId/steps/:index/approve { note?, password?, code? } ──
app.post('/runs/:runId/steps/:index/approve', authMiddleware, requireAction('advisory.generate'),
  zValidator('param', stepParams), zValidator('json', approveBodySchema), async (c) => {
    const user = c.get('user')
    if (!user.tenantId) return c.json({ detail: NO_TENANT }, 403)
    if (!c.env.PLAYBOOK_QUEUE) return c.json({ detail: NOT_SET_UP }, 503)
    const { runId, index } = c.req.valid('param')
    const body = c.req.valid('json')
    const db = getDb(c.env)

    // Check the gate before asking for the code, so a stale or foreign run never uses up a code.
    const gate = await row<{ status: string; current_step: number; step_status: string | null }>(db, sql`
      SELECT r.status, r.current_step, s.status AS step_status FROM playbook_runs r
      LEFT JOIN playbook_run_steps s ON s.run_id = r.run_id AND s.step_index = ${index}
      WHERE r.run_id = ${runId} AND r.tenant_id = ${user.tenantId}`)
    if (!gate) return c.json({ detail: 'Run not found' }, 404)
    if (gate.status !== 'waiting_approval' || gate.current_step !== index || gate.step_status !== 'awaiting_approval') {
      return c.json({ detail: 'This approval was already answered, or the run is no longer waiting.' }, 409)
    }

    const [me] = await db.select().from(users).where(eq(users.userId, user.userId)).limit(1)
    if (!me) return c.json({ detail: 'User not found' }, 404)
    const refused = await stepUp(c, db, me, { password: body.password, code: body.code })
    if (refused) return refused

    const r = await approveGate(db, c.env.PLAYBOOK_QUEUE, caller(user), runId, index, body.note)
    return r.ok ? c.json({ ok: true }) : refusal(c, r)
  })

// ── POST /runs/:runId/steps/:index/reject { reason } ──────────────
app.post('/runs/:runId/steps/:index/reject', authMiddleware, requireAction('advisory.generate'),
  zValidator('param', stepParams), zValidator('json', rejectSchema), async (c) => {
    const user = c.get('user')
    if (!user.tenantId) return c.json({ detail: NO_TENANT }, 403)
    const { runId, index } = c.req.valid('param')
    const r = await rejectGate(getDb(c.env), caller(user), runId, index, c.req.valid('json').reason)
    return r.ok ? c.json({ ok: true }) : refusal(c, r)
  })

// ── POST /runs/:runId/cancel ──────────────────────────────────────
app.post('/runs/:runId/cancel', authMiddleware, requireAction('advisory.generate'), zValidator('param', runIdParam), async (c) => {
  const user = c.get('user')
  if (!user.tenantId) return c.json({ detail: NO_TENANT }, 403)
  const r = await cancelRun(getDb(c.env), caller(user), c.req.valid('param').runId)
  return r.ok ? c.json({ ok: true }) : refusal(c, r)
})

export default app
