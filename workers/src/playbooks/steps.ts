/**
 * playbooks/steps.ts — what each step of a playbook does against the database.
 *
 * A handler gets the run, its own step row and every step row of the run, and returns a
 * StepOutcome. It never moves the run on itself: engine.ts applies transition() to the outcome.
 * Handlers only read, queue an agent job (the same kind of job the dashboard queues), or, in
 * close_advisory, resolve advisories in one statement that re-checks the alert and writes the audit
 * log. Every query is scoped to the run's tenant.
 */
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { ACTIVE_ADVISORY_STATUSES } from '../lib/advisoryScope'
import { jobRefusal } from '../lib/agentPolicy'
import { chooseAgent } from '../lib/agentRouting'
import { scanTargetRefusal } from '../lib/scanTarget'
import { agentPolicy } from '../services/agentPolicy'
import { routeAgents } from '../services/agentRouting'
import { lastSbomColumn, sameProblemOpen, stillDetectedMessage } from '../kg/detection'
import { RECHECK_UNSUPPORTED, SETTLE_DELAY_SECONDS, detectionDecision, recheckJobFor, scanWait, type RecheckJob } from './logic'
import type { Output, RunStatus, StepDef, StepKind, StepOutcome, StepStatus, TargetType } from './types'

export interface RunRow {
  run_id: string
  tenant_id: string
  playbook_id: string
  event_id: string | null
  asset_id: string | null
  target_type: TargetType
  target_id: string
  status: RunStatus
  current_step: number
  started_at: string
  steps_snapshot: StepDef[]
}

export interface StepRow {
  run_id: string
  step_index: number
  kind: StepKind
  status: StepStatus
  output: Output
  scan_id: string | null
  attempts: number
  started_at: string | null
  approval_by: string | null
}

export interface StepContext {
  db: DB
  run: RunRow
  step: StepRow
  steps: StepRow[]
  now: number
}

export type StepHandler = (ctx: StepContext) => Promise<StepOutcome>

const ACTIVE_ADVISORY = [...ACTIVE_ADVISORY_STATUSES] as string[]
const GONE = 'The alert or its device no longer exists.'
const NO_AGENT = 'No EagleEye agent is installed on this device, so it cannot be re-checked. Install the agent, or scan the device yourself and close the advisory by hand.'
const PHONE_NO_SBOM = 'The EagleEye app on a phone reports its inventory only; it does not build an SBOM.'
const NO_SCANNER = 'No online agent can scan this device\'s network.'

const done = (output: Output): StepOutcome => ({ kind: 'done', output })
const fail = (reason: string, output: Output = {}): StepOutcome => ({ kind: 'fail', reason, output })
const first = <T>(r: { rows: unknown[] }): T | undefined => r.rows[0] as T | undefined
const iso = (v: unknown): string | null => {
  if (v === null || v === undefined || v === '') return null
  const d = v instanceof Date ? v : new Date(String(v))
  return Number.isNaN(d.getTime()) ? null : d.toISOString()
}
const stepOf = (steps: StepRow[], kind: StepKind) => steps.find(s => s.kind === kind)

// ── 1. recheck ─────────────────────────────────────────────────────
interface Target { event_type: string; asset_id: string; ip_address: string; hostname: string | null }

async function recheck({ db, run, now }: StepContext): Promise<StepOutcome> {
  const target = first<Target>(await db.execute(sql`
    SELECT e.event_type::text AS event_type, a.asset_id, a.ip_address, a.hostname
    FROM events e JOIN assets a ON a.asset_id = e.asset_id
    WHERE e.event_id = ${run.event_id} AND a.tenant_id = ${run.tenant_id}`))
  if (!target) return fail(GONE)
  const job = recheckJobFor(target.event_type)
  if (!job) return fail(RECHECK_UNSUPPORTED, { alert_type: target.event_type })
  const base: Output = { job, device: target.hostname || target.ip_address, queued_at: new Date(now).toISOString() }
  return job === 'active' ? queueActive(db, run, target, base) : queueOnHost(db, run, target, job, base)
}

/** An SBOM or inventory: the agent installed on the device itself does it. */
async function queueOnHost(db: DB, run: RunRow, target: Target, job: Exclude<RecheckJob, 'active'>, base: Output): Promise<StepOutcome> {
  const agent = first<{ agent_id: string; kind: string | null }>(await db.execute(sql`
    SELECT agent_id, kind FROM agents
    WHERE host_asset_id = ${target.asset_id} AND retired_at IS NULL
    ORDER BY last_heartbeat DESC NULLS LAST LIMIT 1`))
  if (!agent) return fail(NO_AGENT, base)
  if (job === 'sbom' && agent.kind === 'mobile') return fail(PHONE_NO_SBOM, base)
  const refusal = jobRefusal((await agentPolicy(db, agent.agent_id))?.resolved.effective ?? {}, job)
  if (refusal) return fail(`${refusal} Change it on the Agents page.`, base)

  // A job already on its way brings the fresh result. A running quick SBOM lists only changed
  // folders, so it does not count: a full one is queued and runs after it.
  const open = first<{ scan_id: string }>(await db.execute(sql`
    SELECT scan_id FROM scan_results
    WHERE scan_type = ${job} AND subnet = ${target.asset_id} AND status IN ('pending', 'running')
      AND (status = 'pending' OR network_info->>'sbom_mode' IS DISTINCT FROM 'quick')
    ORDER BY started_at DESC LIMIT 1`))
  if (open) return done({ ...base, scan_id: open.scan_id, agent_id: agent.agent_id, reused: true })

  const inserted = first<{ scan_id: string }>(await db.execute(sql`
    INSERT INTO scan_results (agent_id, tenant_id, scan_type, subnet, status, hosts_discovered, raw_results, network_info)
    VALUES (${agent.agent_id}, ${run.tenant_id}, ${job}, ${target.asset_id}, 'pending', 0, '[]'::jsonb,
            ${JSON.stringify({ playbook_run_id: run.run_id })}::jsonb)
    RETURNING scan_id`))
  if (!inserted) return fail('The re-check job could not be queued.', base)
  return done({ ...base, scan_id: inserted.scan_id, agent_id: agent.agent_id, reused: false })
}

/** An active scan of the device's address, by the agent the dashboard would choose for it. */
async function queueActive(db: DB, run: RunRow, target: Target, base: Output): Promise<StepOutcome> {
  const agents = await routeAgents(db, run.tenant_id)
  const targetRefusal = scanTargetRefusal(target.ip_address, agents.flatMap(a => a.networks))
  if (targetRefusal) return fail(targetRefusal, base)
  const decision = chooseAgent(target.ip_address, agents)
  if (!decision.agent_id) return fail(decision.reason || NO_SCANNER, base)
  const refusal = jobRefusal((await agentPolicy(db, decision.agent_id))?.resolved.effective ?? {}, 'active')
  if (refusal) return fail(`${refusal} Change it on the Agents page.`, base)

  const open = first<{ scan_id: string }>(await db.execute(sql`
    SELECT scan_id FROM scan_results
    WHERE scan_type = 'active' AND agent_id = ${decision.agent_id} AND subnet = ${target.ip_address}
      AND status IN ('pending', 'running')
    ORDER BY started_at DESC LIMIT 1`))
  const out = { ...base, agent_id: decision.agent_id, agent: decision.name }
  if (open) return done({ ...out, scan_id: open.scan_id, reused: true })

  const inserted = first<{ scan_id: string }>(await db.execute(sql`
    INSERT INTO scan_results (agent_id, tenant_id, scan_type, subnet, status, hosts_discovered, raw_results, network_info)
    VALUES (${decision.agent_id}, ${run.tenant_id}, 'active', ${target.ip_address}, 'pending', 0, '[]'::jsonb,
            ${JSON.stringify({ playbook_run_id: run.run_id })}::jsonb)
    RETURNING scan_id`))
  if (!inserted) return fail('The re-check job could not be queued.', out)
  return done({ ...out, scan_id: inserted.scan_id, reused: false })
}

// ── 2. wait_for_scan ───────────────────────────────────────────────
async function waitForScan({ db, step, steps, now }: StepContext): Promise<StepOutcome> {
  const re = stepOf(steps, 'recheck')
  const scanId = (re?.scan_id ?? re?.output['scan_id'] ?? null) as string | null
  const queuedAt = (re?.output['queued_at'] ?? null) as string | null
  if (!scanId || !queuedAt) return fail('The re-check job was removed before it ran.')
  const job = first<{ status: string; failure_reason: string | null; completed_at: unknown; newer_completed_at: unknown }>(await db.execute(sql`
    SELECT s.status, s.failure_reason, s.completed_at,
      (SELECT max(n.completed_at) FROM scan_results n
        WHERE n.scan_type = s.scan_type AND n.subnet = s.subnet AND n.tenant_id IS NOT DISTINCT FROM s.tenant_id
          AND n.status = 'completed' AND n.completed_at >= ${queuedAt}::timestamptz) AS newer_completed_at
    FROM scan_results s WHERE s.scan_id = ${scanId}`))
  if (!job) return fail('The re-check job was removed before it ran.')
  const waitedMs = now - (Date.parse(step.started_at ?? '') || now)
  const decision = scanWait({
    status: job.status, failureReason: job.failure_reason, newerCompleted: !!job.newer_completed_at,
    waitedMs, attempt: step.attempts,
  })
  const output: Output = { scan_status: job.status, checks: step.attempts }
  if (decision.kind === 'wait') return { kind: 'wait', delaySeconds: decision.delaySeconds, output }
  if (decision.kind === 'fail') return fail(decision.reason, output)
  const completedAt = job.status === 'completed' ? iso(job.completed_at) : iso(job.newer_completed_at)
  return done({ ...output, completed_at: completedAt ?? iso(job.newer_completed_at) })
}

// ── 3. check_still_detected ────────────────────────────────────────
interface Facts {
  alert_status: string; resolved_at: unknown; alert_type: string; port: string | null
  hostname: string | null; ip_address: string | null; last_scanned: unknown; last_sbom: unknown; open: boolean
}

async function checkStillDetected({ db, run, steps, now }: StepContext): Promise<StepOutcome> {
  const f = first<Facts>(await db.execute(sql`
    SELECT e.status::text AS alert_status, e.resolved_at, e.event_type::text AS alert_type, e.details->>'port' AS port,
      a.hostname, a.ip_address, a.last_scanned, ${sql.raw(lastSbomColumn('a'))},
      EXISTS (SELECT 1 FROM events o WHERE ${sql.raw(sameProblemOpen('o', 'e'))}) AS open
    FROM events e JOIN assets a ON a.asset_id = e.asset_id
    WHERE e.event_id = ${run.event_id} AND a.tenant_id = ${run.tenant_id}`))
  if (!f) return fail(GONE)
  const evidence: Output = {
    alert_status: f.alert_status, resolved_at: iso(f.resolved_at),
    last_scanned: iso(f.last_scanned), last_sbom: iso(f.last_sbom),
  }
  const scanCompletedAt = (stepOf(steps, 'wait_for_scan')?.output['completed_at'] ?? null) as string | null
  const decision = detectionDecision({ open: !!f.open, scanCompletedAt, now })
  if (decision === 'clear') return done(evidence)
  if (decision === 'settle') return { kind: 'wait', delaySeconds: SETTLE_DELAY_SECONDS, output: { ...evidence, settling: true } }
  return { kind: 'end', outcome: 'still_detected', output: { ...evidence, settling: false, message: stillDetectedMessage(f) } }
}

// ── 4. approval ────────────────────────────────────────────────────
async function approval({ db, run }: StepContext): Promise<StepOutcome> {
  const n = Number(first<{ n: number }>(await db.execute(sql`
    SELECT count(*)::int AS n FROM advisories v
    WHERE v.event_id = ${run.event_id} AND v.status::text IN ${ACTIVE_ADVISORY}`))?.n ?? 0)
  const summary = n === 0
    ? 'There is no open advisory for this alert. Approving finishes the run; nothing is closed.'
    : `Approving closes ${n} open advisor${n === 1 ? 'y' : 'ies'} of this alert.`
  return { kind: 'gate', output: { open_advisories: n, summary } }
}

// ── 5. close_advisory ──────────────────────────────────────────────
async function closeAdvisory({ db, run, steps }: StepContext): Promise<StepOutcome> {
  const approver = stepOf(steps, 'approval')?.approval_by ?? null
  const r = first<{
    found: number; still_detected: boolean; advisory_ids: string[] | null
    hostname: string | null; ip_address: string | null; last_scanned: unknown; last_sbom: unknown; alert_type: string | null; port: string | null
  }>(await db.execute(sql`
    WITH target AS (
      SELECT e.event_id, e.asset_id, e.event_type, e.details, a.hostname, a.ip_address, a.last_scanned, ${sql.raw(lastSbomColumn('a'))}
      FROM events e JOIN assets a ON a.asset_id = e.asset_id
      WHERE e.event_id = ${run.event_id} AND a.tenant_id = ${run.tenant_id}
    ), live AS (
      SELECT o.event_id FROM events o JOIN target t ON ${sql.raw(sameProblemOpen('o', 't'))} LIMIT 1
    ), prev AS (
      SELECT v.advisory_id, v.status::text AS prev_status FROM advisories v JOIN target t ON v.event_id = t.event_id
      WHERE v.status::text IN ${ACTIVE_ADVISORY}
    ), upd AS (
      UPDATE advisories v SET status = 'resolved', resolved_at = now()
      FROM prev p
      WHERE v.advisory_id = p.advisory_id AND v.status::text IN ${ACTIVE_ADVISORY} AND NOT EXISTS (SELECT 1 FROM live)
        -- A cancel that landed after this step was claimed wins: nothing is closed.
        AND EXISTS (SELECT 1 FROM playbook_runs pr WHERE pr.run_id = ${run.run_id} AND pr.status = 'running')
      RETURNING v.advisory_id, p.prev_status
    ), aud AS (
      INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
      SELECT ${approver}::uuid, ${run.tenant_id}::uuid, 'advisory_status_update', upd.advisory_id::text,
             jsonb_build_object('status', upd.prev_status),
             jsonb_build_object('status', 'resolved', 'via', 'playbook', 'run_id', ${run.run_id}::text,
                                'last_scanned', (SELECT last_scanned FROM target), 'last_sbom', (SELECT last_sbom FROM target))
      FROM upd
      RETURNING 1
    )
    SELECT (SELECT count(*) FROM target)::int AS found,
           EXISTS (SELECT 1 FROM live) AS still_detected,
           (SELECT json_agg(advisory_id) FROM upd) AS advisory_ids,
           (SELECT count(*) FROM aud)::int AS audited,
           t.hostname, t.ip_address, t.last_scanned, t.last_sbom, t.event_type::text AS alert_type, t.details->>'port' AS port
    FROM (SELECT 1) one LEFT JOIN target t ON true`))
  if (!r || !r.found) return fail(GONE)
  if (r.still_detected) {
    return { kind: 'end', outcome: 'still_detected', output: { message: stillDetectedMessage(r), closed: 0 } }
  }
  const ids = r.advisory_ids ?? []
  return ids.length
    ? { kind: 'end', outcome: 'closed', output: { closed: ids.length, advisory_ids: ids } }
    : { kind: 'end', outcome: 'nothing_to_close', output: { closed: 0 } }
}

export const STEP_HANDLERS: Record<StepKind, StepHandler> = {
  recheck,
  wait_for_scan: waitForScan,
  check_still_detected: checkStillDetected,
  approval,
  close_advisory: closeAdvisory,
}
