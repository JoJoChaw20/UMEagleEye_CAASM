/**
 * playbooks/learn.ts: Plan A's learning sweep (docs/superpowers/specs/2027-01-01-learning-playbooks-design.md).
 *
 * One pass over one tenant, safe to repeat (each change is claimed with a conditional UPDATE first):
 *  - a scan closed the alert but its advisory is still open: the verification playbook starts by itself (once per
 *    advisory, ever; within the tenant's cap of active runs). The approval step is unchanged: a person still approves.
 *  - a fix check found the problem still there: the alert is flagged `fix_failed` (ranks higher, lib/alertRank.ts) and
 *    everyone in the organisation gets a notice.
 *  - a problem a fix check closed in the last 90 days is open again: the run is marked came back, the alert is flagged,
 *    and a notice.
 * Run from a `playbook_learn` message on the playbook queue (queues/playbooks.ts): the knowledge-graph job sends one
 * per tenant it touched (kg/sync.ts), the 6-hourly cron one per active tenant (cron/triggers.ts).
 */
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, isoShift, jsonList, rows } from '../db/d1Sql'
import { tenantNotices } from '../db/schema.d1'
import { ACTIVE_ADVISORY_STATUSES } from '../lib/advisoryScope'
import { priorityExpr } from '../lib/priority'
import { sameProblemOpen } from '../kg/detection'
import { BUILTIN_PLAYBOOKS, playbookForAlertType } from './builtins'
import { recheckJobFor } from './logic'
import { startRun, type QueueLike } from './engine'

export const AUTO_CONTEXT = 'Started automatically: the last scan no longer found the problem.'
/** A closed problem found again within this many days counts as come back. */
export const CAME_BACK_DAYS = 90
/** A failed fix is announced only when the check finished this recently (older runs are read quietly). */
export const ANNOUNCE_DAYS = 7
export const NOTICE_DAYS = 14
/** At most this many automatic starts looked at per pass (the cap of active runs limits it further). */
const CANDIDATES = 20

const VERIFY_IDS = BUILTIN_PLAYBOOKS.map((p) => p.id)
const FINISHED = sql`r.completed_at IS NOT NULL AND r.target_type = 'advisory' AND r.playbook_id IN ${jsonList(VERIFY_IDS)}`

export interface LearnResult { started: number; failed: number; cameBack: number }

const place = (host: string | null) => (host ? `on ${host}` : 'on a device')

/** Flags the run's alert and every open alert of the same problem (the one a scan reopened or raised again). */
async function flagAlerts(db: DB, tenantId: string, eventId: string, reason: 'still_detected' | 'came_back'): Promise<void> {
  await db.run(sql`
    UPDATE events SET details = json_set(COALESCE(details, '{}'), '$.fix_failed', json('true'), '$.fix_failed_reason', ${reason}, '$.fix_failed_at', ${NOW_ISO})
    WHERE event_id IN (
      SELECT o.event_id FROM events o JOIN events e ON e.event_id = ${eventId} JOIN assets a ON a.asset_id = o.asset_id
      WHERE a.tenant_id = ${tenantId} AND (o.event_id = e.event_id OR (${sql.raw(sameProblemOpen('o', 'e'))})))`)
}

async function notify(db: DB, tenantId: string, body: string): Promise<void> {
  await db.insert(tenantNotices).values({ tenantId, userId: null, kind: 'fix_check', body, expiresAt: new Date(Date.now() + NOTICE_DAYS * 86_400_000) })
}

/** The sweep for one tenant (see the header). */
export async function learnFromScans(db: DB, queue: QueueLike, tenantId: string): Promise<LearnResult> {
  const out: LearnResult = { started: 0, failed: 0, cameBack: 0 }
  const [tenant] = await rows<{ ok: number }>(db, sql`SELECT 1 AS ok FROM tenants WHERE tenant_id = ${tenantId} AND is_active = 1 AND deleted_at IS NULL`)
  if (!tenant) return out

  // 1. Start: the scan no longer finds the problem, the advisory is still open, no fix check ever ran for it, and something
  // can re-check the device (playbooks/steps.ts): its own agent for a software list or inventory (a phone makes no
  // software list), any agent of the organisation for a port scan. Otherwise the check could only fail.
  const candidates = await rows<{ advisory_id: string; event_type: string; on_host: number; on_host_pc: number; any_agent: number }>(db, sql`
    SELECT advisories.advisory_id, events.event_type,
           EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = events.asset_id AND g.retired_at IS NULL) AS on_host,
           EXISTS (SELECT 1 FROM agents g WHERE g.host_asset_id = events.asset_id AND g.retired_at IS NULL AND g.kind IS NOT 'mobile') AS on_host_pc,
           EXISTS (SELECT 1 FROM agents g WHERE g.tenant_id = ${tenantId} AND g.retired_at IS NULL) AS any_agent
    FROM advisories
    JOIN events ON events.event_id = advisories.event_id JOIN assets ON assets.asset_id = events.asset_id
    WHERE assets.tenant_id = ${tenantId} AND advisories.status IN ${jsonList(ACTIVE_ADVISORY_STATUSES)} AND events.status = 'resolved'
      AND NOT EXISTS (SELECT 1 FROM playbook_runs r WHERE r.tenant_id = ${tenantId} AND r.target_type = 'advisory' AND r.target_id = advisories.advisory_id)
    ORDER BY ${priorityExpr} DESC LIMIT ${CANDIDATES}`)
  for (const c of candidates) {
    const job = recheckJobFor(c.event_type)
    if (!job || !playbookForAlertType(c.event_type)) continue
    if (!Number(job === 'active' ? c.any_agent : job === 'sbom' ? c.on_host_pc : c.on_host)) continue
    const r = await startRun(db, queue, { userId: null, role: 'system', tenantId }, { advisory_id: c.advisory_id, context: AUTO_CONTEXT }, { auto: true })
    if (r.ok) out.started++
    else if (r.status === 429) break            // the tenant's cap of active runs: the next pass carries on
  }

  // 2. Read each finished fix check once. A recent "still there" is raised and announced.
  const finished = await rows<{ run_id: string; event_id: string | null; outcome: string | null; recent: number; playbook_name: string; hostname: string | null }>(db, sql`
    SELECT r.run_id, r.event_id, r.outcome, r.completed_at >= ${isoShift(`-${ANNOUNCE_DAYS} days`)} AS recent, r.playbook_name, a.hostname
    FROM playbook_runs r LEFT JOIN assets a ON a.asset_id = r.asset_id
    WHERE r.tenant_id = ${tenantId} AND ${FINISHED} AND r.learned_at IS NULL`)
  for (const f of finished) {
    const claimed = await rows(db, sql`UPDATE playbook_runs SET learned_at = ${NOW_ISO} WHERE run_id = ${f.run_id} AND learned_at IS NULL RETURNING run_id`)
    if (!claimed.length || f.outcome !== 'still_detected' || !f.recent || !f.event_id) continue
    await flagAlerts(db, tenantId, f.event_id, 'still_detected')
    await notify(db, tenantId, `The fix check "${f.playbook_name}" ${place(f.hostname)} found the problem still there: the fix didn't work. The alert has moved up the list.`)
    out.failed++
  }

  // 3. Came back: closed by a fix check in the last 90 days, and the same problem is open again.
  const back = await rows<{ run_id: string; event_id: string; completed_at: string; hostname: string | null }>(db, sql`
    SELECT r.run_id, r.event_id, r.completed_at, a.hostname
    FROM playbook_runs r JOIN events e ON e.event_id = r.event_id LEFT JOIN assets a ON a.asset_id = r.asset_id
    WHERE r.tenant_id = ${tenantId} AND ${FINISHED} AND r.outcome = 'closed' AND r.resurfaced_at IS NULL
      AND r.completed_at >= ${isoShift(`-${CAME_BACK_DAYS} days`)}
      AND EXISTS (SELECT 1 FROM events o WHERE ${sql.raw(sameProblemOpen('o', 'e'))})`)
  for (const b of back) {
    const claimed = await rows(db, sql`UPDATE playbook_runs SET resurfaced_at = ${NOW_ISO} WHERE run_id = ${b.run_id} AND resurfaced_at IS NULL RETURNING run_id`)
    if (!claimed.length) continue
    await flagAlerts(db, tenantId, b.event_id, 'came_back')
    await notify(db, tenantId, `A problem fixed ${place(b.hostname)} on ${b.completed_at.slice(0, 10)} was found again: it came back. The alert has moved up the list.`)
    out.cameBack++
  }
  return out
}

/** The 6-hourly cron's share (cron/triggers.ts): one `playbook_learn` message per active tenant. Returns how many. */
export async function queueLearningForAllTenants(db: DB, queue: { send(body: unknown): Promise<unknown> }): Promise<number> {
  const active = await rows<{ tenant_id: string }>(db, sql`SELECT tenant_id FROM tenants WHERE is_active = 1 AND deleted_at IS NULL`)
  for (const t of active) await queue.send({ type: 'playbook_learn', tenantId: t.tenant_id })
  return active.length
}
