/**
 * contract.ts - the chat's get_contract: the caller's own organisation's contract as its Tenant Management page
 * shows it (first and last day, stage, the suspension and deletion days if it is not renewed, a planned deletion),
 * and to its Tenant Superadmin the latest extension request that still applies (else a sentence: none made, or none
 * waiting). The rule itself is in the product help (ph-023,
 * ph-024) and frontend/src/utils/tenantContract.js. The Platform Superadmin sees organisations as counts only
 * (COUNTS_ONLY_RULE in agent.ts): how many are in each stage, requests waiting, deletions planned.
 */
import { eq, isNull } from 'drizzle-orm'
import type { DB } from '../db/client'
import { getDb } from '../db/client'
import { descPg } from '../db/d1Sql'
import { contractRequests, tenants } from '../db/schema.d1'
import type { Env } from '../types'
import type { ToolUser } from '../mcp/tools'
import type { GraphCtx } from './agent'
import { contractStage, malaysiaDate } from '../../../frontend/src/utils/tenantContract.js'

const MEANING: Record<string, string> = {
  open: 'No end date is recorded: nothing happens to the organisation by itself.',
  active: 'The contract is running.',
  ending: 'The contract ends within 30 days; everyone in the organisation sees a banner.',
  grace: 'The contract has ended and is in its 30 days of grace: everything still works until the suspension day.',
  suspended: 'The contract ended over 30 days ago: the organisation is suspended, its data kept until the deletion day.',
  deleting: 'The contract ended over 90 days ago: the organisation\'s data is being deleted.',
}

/** Whether the latest request still says something about the contract as it is: a waiting one, an approval that
 *  is the current last day, or a decline of the last 30 days. An older decision, or an approval the dates have moved
 *  on from, would read as a contradiction. */
function current(r: typeof contractRequests.$inferSelect, end: string | null): boolean {
  if (r.status === 'open') return true
  if (r.status === 'approved') return r.approvedEnd === end
  if (r.status === 'declined') return !!r.decidedAt && Date.now() - r.decidedAt.getTime() < 30 * 86_400_000
  return false
}

/** The contract for the chat, scoped to the caller (see the header). */
export async function loadContract(db: DB, user: ToolUser): Promise<unknown> {
  const today = malaysiaDate()
  if (user.role === 'superadmin') {
    const rows = await db.select({ end: tenants.contractEnd, due: tenants.deletionDueAt }).from(tenants).where(isNull(tenants.deletedAt))
    const byStage: Record<string, number> = {}
    for (const r of rows) { const s = contractStage(r.end, today).stage; byStage[s] = (byStage[s] ?? 0) + 1 }
    const waiting = await db.select({ id: contractRequests.requestId }).from(contractRequests).where(eq(contractRequests.status, 'open'))
    return {
      organisations: rows.length, by_stage: byStage, extension_requests_waiting: waiting.length,
      deletions_planned: rows.filter((r) => r.due).length, where: 'Tenants (each organisation\'s contract, requests and deletions)',
    }
  }
  if (!user.tenantId) return { error: 'No organisation.' }
  const [t] = await db.select().from(tenants).where(eq(tenants.tenantId, user.tenantId)).limit(1)
  if (!t) return { error: 'No organisation.' }
  const s = contractStage(t.contractEnd, today)
  const out: Record<string, unknown> = {
    organisation: t.name, first_day: t.contractStart, last_day: t.contractEnd, stage: s.stage, meaning: MEANING[s.stage],
    ...(s.stage !== 'open' ? { days_left: s.daysLeft, suspended_on_if_not_renewed: s.suspendOn, data_deleted_on_if_not_renewed: s.deleteOn } : {}),
    deletion_planned_for: t.deletionDueAt ? malaysiaDate(t.deletionDueAt) : null,
    where: 'Users (Tenant Management) › Contract and your data',
  }
  if (user.role === 'tenant_superadmin') {
    const [r] = await db.select().from(contractRequests).where(eq(contractRequests.tenantId, t.tenantId)).orderBy(descPg(contractRequests.createdAt)).limit(1)
    // none current: say whether one was ever made, so the chat does not claim "none has been made" after an old decision
    out.extension_request = !r ? 'None has been made.'
      : current(r, t.contractEnd) ? { status: r.status, requested_last_day: r.requestedEnd, approved_last_day: r.approvedEnd, note_from_platform: r.decisionNote }
        : 'None is waiting; earlier requests were decided or withdrawn and no longer apply to the current dates.'
    out.how_to_extend = 'Request extension on the Contract and your data card, before the suspension day; the price and terms are agreed with the platform administrator.'
  } else {
    out.how_to_extend = 'The organisation\'s Tenant Superadmin asks for an extension in UMEagleEye; the price and terms are agreed with the platform administrator.'
  }
  return out
}

/** The route's runner: the signed-in user's own scope (a picked tenant is not used: counts only for the superadmin). */
export function contractRunner(env: Env, user: ToolUser): NonNullable<GraphCtx['contract']> {
  return async () => {
    try {
      return await loadContract(getDb(env), user)
    } catch (err) {
      console.error('[kg-contract] failed:', err instanceof Error ? err.message : err)
      return { error: 'The contract could not be read; answer without it.' }
    }
  }
}
