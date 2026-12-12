// Tenant ownership handover, DB side (rules are in lib/ownership.ts, response shape in lib/ownershipView.ts).
import { and, eq, gt, gte, isNotNull, isNull, lte, or, sql, type SQL } from 'drizzle-orm'
import type { Context } from 'hono'
import type { DB } from '../db/client'
import { NOW_ISO, inJson } from '../db/d1Sql'
import type { Env } from '../types'
import {
  enrolmentTokens, ownershipRecoveries, ownershipTransfers, tenantNotices, tenantRecoveryPlans, users,
} from '../db/schema.d1'
import {
  completionEffects, eligibleTenantUser, ownerChecklist, ownershipChangedNotice, ownershipNoticeExpiry, recoveryNext, restoredNotice, stillOwner, swapStatements, type AfterChoice,
} from '../lib/ownership'
import { auditOwnerInvite, candidateEligible, ownerInviteStatement, type OwnerInvitePlan } from './ownerInvite'
import { audit } from './audit'
import { sendMail } from './mailer'
import { MAIL_MS } from '../lib/mailText'

/**
 * Settles what time alone decides: pending transfers past expires_at become 'expired'; an open recovery
 * past its approval window expires, and one whose 72-hour hold ended (or whose approvals are in but
 * completion did not finish) is completed. `env`, when given, lets a completion send its emails.
 */
export async function settleOwnership(db: DB, tenantId: string, env?: Env): Promise<void> {
  try {
    await settleRecovery(db, tenantId, env)
  } catch (err) {
    console.error('settling recovery failed:', err)   // never blocks transfer settling or the calling route
  }
  try {
    const expired = await db.update(ownershipTransfers).set({ status: 'expired', decidedAt: new Date() })
      .where(and(
        eq(ownershipTransfers.tenantId, tenantId), eq(ownershipTransfers.status, 'pending'),
        lte(ownershipTransfers.expiresAt, NOW_ISO),
      )).returning({ toUserId: ownershipTransfers.toUserId, createdAt: ownershipTransfers.createdAt })
    for (const t of expired) await closeRequestNotice(db, tenantId, t.toUserId, t.createdAt)
  } catch (err) {
    console.error('expiring transfers failed:', err)   // never blocks the calling route
  }
}

/** Notice kinds that ask someone to act on a transfer or recovery. */
const REQUEST_KINDS = ['transfer_request', 'recovery_request', 'recovery_hold', 'recovery_started']
const RECOVERY_KINDS = ['recovery_request', 'recovery_hold', 'recovery_started']

/** Ends the tenant's open notices of these kinds, only where `guard` holds (for a db.batch entry). */
export function closeNoticesStatement(db: DB, tenantId: string, kinds: string[], guard?: SQL) {
  return db.update(tenantNotices).set({ expiresAt: NOW_ISO }).where(and(
    eq(tenantNotices.tenantId, tenantId), inJson(tenantNotices.kind, kinds),
    or(isNull(tenantNotices.expiresAt), gt(tenantNotices.expiresAt, NOW_ISO)), guard,
  ))
}

/** Ends the tenant's open recovery request, hold and started notices (a recovery was disputed, expired or closed). */
export async function closeRecoveryNotices(db: DB, tenantId: string) {
  try {
    await closeNoticesStatement(db, tenantId, RECOVERY_KINDS)
  } catch (err) {
    console.error('closing recovery notices failed:', err)
  }
}

/** Ends the recipient's open 'transfer_request' notice (created at or after the transfer) once the transfer is no longer pending. */
export async function closeRequestNotice(db: DB, tenantId: string, toUserId: string, transferCreatedAt: Date) {
  try {
    await db.update(tenantNotices).set({ expiresAt: NOW_ISO })
      .where(requestNoticeWhere(tenantId, toUserId, transferCreatedAt))
  } catch (err) {
    console.error('closing transfer_request notice failed:', err)
  }
}

function requestNoticeWhere(tenantId: string, toUserId: string, transferCreatedAt: Date) {
  return and(
    eq(tenantNotices.tenantId, tenantId), eq(tenantNotices.userId, toUserId), eq(tenantNotices.kind, 'transfer_request'),
    gte(tenantNotices.createdAt, transferCreatedAt), or(isNull(tenantNotices.expiresAt), gt(tenantNotices.expiresAt, NOW_ISO)),
  )
}

/** `userId` null = every user of the tenant. A failed write is logged, never thrown. */
export async function postNotice(
  db: DB, tenantId: string, userId: string | null, kind: string, body: string, expiresAt: Date | null = null,
) {
  try {
    await db.insert(tenantNotices).values({ tenantId, userId, kind, body, expiresAt })
  } catch (err) {
    console.error(`notice ${kind} failed:`, err)
  }
}

/**
 * Accept + swap as ONE batch (db.batch is atomic on D1). D1 has no transaction clock, so the batch stamps
 * everything with `at`, one time taken before it runs. Order:
 *  1. flip the transfer to 'accepted' (decided_at = at), only if it is still pending, unexpired, for this
 *     recipient, AND the sender is still the owner and the recipient still an active tenant_user (so the flip
 *     never commits without the swap);
 *  2. demote, guarded by "this batch made the flip" (decided_at = at);
 *  3. promote (no-ops unless the tenant has no owner, i.e. unless the demote happened);
 *  4. clear both users from the recovery plan, same guard;
 *  5. close the request notice, an open recovery (it would block the new owner's plan edits) and its notices, same guard.
 * done = the flip, demote and promote each returned 1 row; otherwise nothing changed. There is no row lock
 * (spec 7.4): each statement's WHERE re-checks what the caller read, and nothing runs between the statements.
 */
export async function acceptTransfer(
  db: DB, t: { transferId: string; tenantId: string; fromUserId: string; toUserId: string; createdAt: Date }, after: AfterChoice,
): Promise<{ done: boolean }> {
  const { transferId, tenantId, fromUserId, toUserId } = t
  const at = new Date()
  const atIso = at.toISOString()
  const flipped = sql`exists (select 1 from ownership_transfers where transfer_id = ${transferId}
    and status = 'accepted' and decided_at = ${atIso})`
  const [demote, promote] = swapStatements(tenantId, fromUserId, toUserId, after, flipped)
  const stateOk = sql`${stillOwner(fromUserId, tenantId)} and ${eligibleTenantUser(toUserId, tenantId)}`
  const flip = db.update(ownershipTransfers).set({ status: 'accepted', decidedAt: at })
    .where(and(
      eq(ownershipTransfers.transferId, transferId), eq(ownershipTransfers.status, 'pending'),
      eq(ownershipTransfers.toUserId, toUserId), sql`${ownershipTransfers.expiresAt} > ${atIso}`, stateOk,
    )).returning({ transferId: ownershipTransfers.transferId })
  const clearPlan = clearPlanStatement(db, tenantId, fromUserId, toUserId, flipped)
  const closeNotice = db.update(tenantNotices).set({ expiresAt: NOW_ISO })
    .where(and(requestNoticeWhere(tenantId, toUserId, t.createdAt), flipped))
  const closeRecovery = db.update(ownershipRecoveries).set({ status: 'cancelled' })
    .where(and(
      eq(ownershipRecoveries.tenantId, tenantId), inJson(ownershipRecoveries.status, ['awaiting_approval', 'on_hold']), flipped,
    ))
  const res = await db.batch([
    flip, demote.build(db), promote.build(db), clearPlan, closeNotice, closeRecovery,
    closeNoticesStatement(db, tenantId, RECOVERY_KINDS, flipped),
  ] as any) as unknown as unknown[][]
  const [f, d, p] = res
  return { done: f!.length === 1 && d!.length === 1 && p!.length === 1 }
}

/** Removes both users from the tenant's recovery-plan positions, only where `guard` holds. */
export function clearPlanStatement(db: DB, tenantId: string, a: string, b: string, guard: SQL) {
  const nullIfMember = (col: string) => sql`case when ${sql.raw(col)} in (${a}, ${b}) then null else ${sql.raw(col)} end`
  return db.update(tenantRecoveryPlans).set({
    successorId: nullIfMember('successor_id'), approver1Id: nullIfMember('approver1_id'),
    approver2Id: nullIfMember('approver2_id'), updatedAt: new Date(),
  }).where(and(eq(tenantRecoveryPlans.tenantId, tenantId), guard))
}

export type OpenRecovery = typeof ownershipRecoveries.$inferSelect

/** The tenant's open recovery (awaiting approval or on hold), if any. */
export async function openRecovery(db: DB, tenantId: string): Promise<OpenRecovery | undefined> {
  const [r] = await db.select().from(ownershipRecoveries).where(and(
    eq(ownershipRecoveries.tenantId, tenantId), inJson(ownershipRecoveries.status, ['awaiting_approval', 'on_hold']),
  )).limit(1)
  return r
}

/** Former owner still owner and successor still an eligible tenant_user (same fragment as the swap): what a completion needs. */
function recoveryStateOk(r: OpenRecovery) {
  return sql`${stillOwner(r.formerOwnerId, r.tenantId)} and ${eligibleTenantUser(r.successorId, r.tenantId)}`
}

/**
 * Emergency completion as ONE batch (atomic on D1), so a concurrent change leaves nothing half-done. There is
 * no row lock (spec 7.4), and no transaction clock: the batch stamps with `at`, taken once before it runs.
 *  1. flip the recovery to 'completed' (completed_at = at) only if it is still open, both approvals are in,
 *     the approval window / hold allows it, the former owner is still the owner and the successor still an
 *     active Tenant user;
 *  2. every other statement is guarded by "this batch made the flip" (completed_at = at): demote with
 *     deactivate_now (former owner suspended), promote, sessions_valid_after = at for the former owner, delete
 *     unused enrolment tokens (uses = 0), clear both users from the plan, cancel a transfer still pending in
 *     the tenant (it would block the new owner, who cannot cancel it), end the request, hold and started notices.
 * done = flip, demote and promote each returned 1 row; otherwise nothing changed. On success the notices, audit
 * and emails follow outside the batch.
 */
export async function completeRecovery(db: DB, r: OpenRecovery, env?: Env, c: Context | null = null): Promise<{ done: boolean }> {
  const { recoveryId, tenantId, formerOwnerId, successorId } = r
  const at = new Date()
  const atIso = at.toISOString()
  const flipped = sql`exists (select 1 from ownership_recoveries where recovery_id = ${recoveryId}
    and status = 'completed' and completed_at = ${atIso})`
  const [demote, promote] = swapStatements(tenantId, formerOwnerId, successorId, { mode: 'deactivate_now' }, flipped)
  const flip = db.update(ownershipRecoveries).set({ status: 'completed', completedAt: at })
    .where(and(
      eq(ownershipRecoveries.recoveryId, recoveryId),
      sql`((${ownershipRecoveries.status} = 'awaiting_approval' and ${ownershipRecoveries.expiresAt} > ${atIso})
        or (${ownershipRecoveries.status} = 'on_hold' and ${ownershipRecoveries.holdUntil} <= ${atIso}))`,
      isNotNull(ownershipRecoveries.approver1At), isNotNull(ownershipRecoveries.approver2At), recoveryStateOk(r),
    )).returning({ recoveryId: ownershipRecoveries.recoveryId })
  const signOut = db.update(users).set({ sessionsValidAfter: at })
    .where(and(eq(users.userId, formerOwnerId), flipped))
  const revokeTokens = db.delete(enrolmentTokens)
    .where(and(eq(enrolmentTokens.tenantId, tenantId), eq(enrolmentTokens.uses, 0), flipped))
  const clearPlan = clearPlanStatement(db, tenantId, formerOwnerId, successorId, flipped)
  const dropTransfer = db.update(ownershipTransfers).set({ status: 'cancelled', decidedAt: at })
    .where(and(eq(ownershipTransfers.tenantId, tenantId), eq(ownershipTransfers.status, 'pending'), flipped))
  const closeNotices = closeNoticesStatement(db, tenantId, REQUEST_KINDS, flipped)
  const res = await db.batch([
    flip, demote.build(db), promote.build(db), signOut, revokeTokens, clearPlan, dropTransfer, closeNotices,
  ] as any) as unknown as unknown[][]
  const [f, d, p] = res
  const done = f!.length === 1 && d!.length === 1 && p!.length === 1
  if (done) {
    try {
      await afterRecovery(db, r, env, c)   // the swap is committed; a notice failure must not undo or hide it
    } catch (err) {
      console.error('after-recovery notices failed:', err)
    }
  }
  return { done }
}

const today = () => new Date().toISOString().slice(0, 10)

async function afterRecovery(db: DB, r: OpenRecovery, env: Env | undefined, c: Context | null) {
  const names = await db.select({ userId: users.userId, username: users.username, email: users.email }).from(users)
    .where(inJson(users.userId, [r.formerOwnerId, r.successorId]))
  const former = names.find((n) => n.userId === r.formerOwnerId)
  const successor = names.find((n) => n.userId === r.successorId)
  const note = ownershipChangedNotice(former?.username ?? '', successor?.username ?? '', today())
  await postNotice(db, r.tenantId, null, 'ownership_changed', note, ownershipNoticeExpiry())
  await postNotice(db, r.tenantId, r.successorId, 'owner_checklist', ownerChecklist(completionEffects(r.reason).checklistHasAgentKeys))
  await audit(db, c, {
    userId: r.successorId, tenantId: r.tenantId, actionType: 'ownership.recovered', targetEntity: r.formerOwnerId,
    previousState: { owner: r.formerOwnerId },
    newState: { owner: r.successorId, recovery_id: r.recoveryId, reason: r.reason },
  })
  if (env) {
    for (const to of [former?.email, successor?.email]) {
      if (to) await sendMail(env, { to, subject: 'Tenant ownership changed', text: note, ms: MAIL_MS.ownershipChanged() })
    }
  }
}

/** A recovery that can no longer complete (owner or successor changed) is closed as 'cancelled' so a new one can start. */
export async function closeStaleRecovery(db: DB, r: OpenRecovery) {
  const closed = await db.update(ownershipRecoveries).set({ status: 'cancelled' })
    .where(and(
      eq(ownershipRecoveries.recoveryId, r.recoveryId), inJson(ownershipRecoveries.status, ['awaiting_approval', 'on_hold']),
      sql`not (${recoveryStateOk(r)})`,
    )).returning({ recoveryId: ownershipRecoveries.recoveryId })
  if (closed.length) await closeRecoveryNotices(db, r.tenantId)
}

async function settleRecovery(db: DB, tenantId: string, env?: Env) {
  const r = await openRecovery(db, tenantId)
  if (!r) return
  const next = recoveryNext(r, 'settle', new Date())
  if (next?.status === 'expired') {
    const expired = await db.update(ownershipRecoveries).set({ status: 'expired' }).where(and(
      eq(ownershipRecoveries.recoveryId, r.recoveryId), eq(ownershipRecoveries.status, 'awaiting_approval'),
      lte(ownershipRecoveries.expiresAt, NOW_ISO),
    )).returning({ recoveryId: ownershipRecoveries.recoveryId })
    if (expired.length) await closeRecoveryNotices(db, tenantId)
    return
  }
  // complete_now: the hold ended. Or both approvals are in for an immediate reason but completion did not finish.
  const approvedNotCompleted = r.status === 'awaiting_approval' && !!r.approver1At && !!r.approver2At
  if (next?.status === 'complete_now' || approvedNotCompleted) {
    const { done } = await completeRecovery(db, r, env)
    if (!done) await closeStaleRecovery(db, r)
  }
}


type Person = { userId: string; username: string; email: string | null }

/**
 * Path C, platform restore, as ONE batch (atomic on D1), so the tenant never ends without an owner. No row
 * lock (spec 7.4); the batch stamps with `at`, taken once before it runs:
 *  1. demote + suspend the current owner (role tenant_user, is_active = 0, actions cleared, sessions_valid_after = at),
 *     only if they are still the owner AND (for an existing invited account) that account is still promotable, so
 *     the demote cannot commit without the promote;
 *  2. guarded by "this batch demoted the owner" (sessions_valid_after = at and is_active = 0): delete unused
 *     enrolment tokens (uses = 0), clear the owner and the invited account from the recovery plan, cancel an open
 *     transfer and recovery, end their request notices;
 *  3. the owner write from services/ownerInvite.ts: promote the existing account (guarded: no owner left, still
 *     eligible, demote happened) or insert a new Tenant Superadmin (a NOT NULL on a guarded value raises if an owner
 *     is still present or the demote did not happen, and the raise rolls the whole batch back; the unique index
 *     uq_users_one_tenant_superadmin is the final backstop).
 * done = demote (when there was an owner) and the owner write each returned 1 row; otherwise nothing changed.
 * Notices, audit and emails follow outside the batch.
 */
export async function restoreOwnership(
  db: DB, c: Context | null,
  i: { tenantId: string; platformUserId: string; email: string; plan: Extract<OwnerInvitePlan, { ok: true }>; formerOwner: Person | null },
  env?: Env,
): Promise<{ done: boolean; newOwner?: Person }> {
  const { tenantId, plan, email, formerOwner } = i
  const oldId = formerOwner?.userId
  const candidateId = plan.existing?.userId
  const at = new Date()
  const atIso = at.toISOString()
  const stmts: unknown[] = []
  let demoteAt = -1
  let demoted: SQL | undefined
  if (oldId) {
    demoted = sql`exists (select 1 from users where user_id = ${oldId} and tenant_id = ${tenantId}
      and role = 'tenant_user' and is_active = 0 and sessions_valid_after = ${atIso})`
    demoteAt = stmts.length
    stmts.push(db.update(users).set({
      role: 'tenant_user', isActive: false, actions: [], scheduledDeactivationAt: null, sessionsValidAfter: at,
    }).where(and(
      eq(users.userId, oldId), eq(users.tenantId, tenantId), eq(users.role, 'tenant_superadmin'),
      candidateId ? candidateEligible(candidateId, tenantId) : undefined,
    )).returning({ userId: users.userId }))
    stmts.push(db.delete(enrolmentTokens).where(and(eq(enrolmentTokens.tenantId, tenantId), eq(enrolmentTokens.uses, 0), demoted)))
    stmts.push(clearPlanStatement(db, tenantId, oldId, candidateId ?? oldId, demoted))
    stmts.push(db.update(ownershipTransfers).set({ status: 'cancelled', decidedAt: at })
      .where(and(eq(ownershipTransfers.tenantId, tenantId), eq(ownershipTransfers.status, 'pending'), demoted)))
    stmts.push(db.update(ownershipRecoveries).set({ status: 'cancelled' })
      .where(and(eq(ownershipRecoveries.tenantId, tenantId), inJson(ownershipRecoveries.status, ['awaiting_approval', 'on_hold']), demoted)))
    stmts.push(closeNoticesStatement(db, tenantId, REQUEST_KINDS, demoted))
  }
  const ownerAt = stmts.length
  stmts.push(ownerInviteStatement(db, plan, tenantId, email, demoted))
  if (!oldId) {
    // No owner to demote: the unused enrolment tokens still go, once this batch made the new owner.
    stmts.push(db.delete(enrolmentTokens).where(and(
      eq(enrolmentTokens.tenantId, tenantId), eq(enrolmentTokens.uses, 0),
      sql`exists (select 1 from users where email = ${email} and tenant_id = ${tenantId} and role = 'tenant_superadmin')`,
    )))
  }
  const res = await db.batch(stmts as any) as unknown as unknown[][]
  const added = res[ownerAt]![0] as Person | undefined
  const done = (!oldId || res[demoteAt]!.length === 1) && !!added
  if (!done || !added) return { done: false }
  try {
    await afterRestore(db, c, tenantId, i.platformUserId, formerOwner, added, plan, email, env)
  } catch (err) {
    console.error('after-restore notices failed:', err)   // the restore is committed; a notice failure must not hide it
  }
  return { done: true, newOwner: added }
}

async function afterRestore(
  db: DB, c: Context | null, tenantId: string, platformUserId: string, former: Person | null, added: Person,
  plan: Extract<OwnerInvitePlan, { ok: true }>, email: string, env: Env | undefined,
) {
  const date = today()
  await postNotice(db, tenantId, null, 'ownership_restored', restoredNotice(date), ownershipNoticeExpiry())
  if (former) await postNotice(db, tenantId, null, 'ownership_changed', ownershipChangedNotice(former.username, added.username, date), ownershipNoticeExpiry())
  await postNotice(db, tenantId, added.userId, 'owner_checklist', ownerChecklist(true))
  await auditOwnerInvite(db, c, { userId: platformUserId, role: 'superadmin' }, tenantId, plan, added, email)
  await audit(db, c, {
    userId: platformUserId, tenantId, actionType: 'ownership.restored', targetEntity: added.userId,
    previousState: { owner: former?.userId ?? null }, newState: { owner: added.userId },
  })
  if (env) {
    const text = former
      ? ownershipChangedNotice(former.username, added.username, date) + ' ' + restoredNotice(date)
      : restoredNotice(date)
    for (const to of [former?.email, added.email]) {
      if (to) await sendMail(env, { to, subject: 'Tenant ownership restored', text, ms: MAIL_MS.ownershipRestored() })
    }
  }
}
