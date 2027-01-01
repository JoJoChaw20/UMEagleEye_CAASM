// Contract extension requests: the tenant superadmin asks for a later last day; the platform superadmin is emailed,
// and approves (the new last day is set through the same change as PUT /tenants/:id/contract, so a contract
// suspension and its planned deletion are undone) or declines with a note; the requester gets an email and a notice.
// The system records the ask only: the price and the paperwork are agreed outside it (it takes no payment).
// A tenant suspended by its contract cannot sign in, so it asks before the suspension day; after that, outside.
import { Hono, type Context } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, eq } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requirePlatformSuperadmin, requireTenantSuperadmin } from '../middleware/auth'
import { getDb, type DB } from '../db/client'
import { descPg, inJson } from '../db/d1Sql'
import { contractRequests, tenantNotices, tenants, users } from '../db/schema.d1'
import { audit } from '../services/audit'
import { sendMail } from '../services/mailer'
import { MAIL_MS } from '../lib/mailText'
import { isFkViolation, isUniqueViolation } from '../lib/fkViolation'
import { contractChange } from '../services/tenantLifecycle'
import { addDays, contractDateText, isContractDate, malaysiaDate } from '../../../frontend/src/utils/tenantContract.js'

const router = new Hono<{ Bindings: Env }>()

/** How far ahead a last day may be asked for */
const MAX_YEARS_DAYS = 5 * 366
const NOTICE_DAYS = 30
const NOT_FOUND = { detail: 'Request not found' }

type Row = typeof contractRequests.$inferSelect

/** The requests as the pages read them, with the requester's and the decider's usernames. */
async function out(db: DB, rows: Row[]) {
  const ids = [...new Set(rows.flatMap((r) => [r.requestedBy, r.decidedBy]).filter((x): x is string => !!x))]
  const names = new Map(ids.length ? (await db.select({ id: users.userId, name: users.username }).from(users).where(inJson(users.userId, ids))).map((u) => [u.id, u.name] as const) : [])
  return rows.map((r) => ({
    request_id: r.requestId, status: r.status, requested_end: r.requestedEnd, current_end: r.currentEnd, message: r.message,
    requested_by: r.requestedBy ? names.get(r.requestedBy) ?? null : null, created_at: r.createdAt,
    decided_by: r.decidedBy ? names.get(r.decidedBy) ?? null : null, decided_at: r.decidedAt, approved_end: r.approvedEnd, decision_note: r.decisionNote,
  }))
}

/** The open request of each tenant (the Tenants page's rows). */
export async function openRequests(db: DB) {
  const rows = await db.select().from(contractRequests).where(eq(contractRequests.status, 'open'))
  return new Map((await out(db, rows)).map((r, i) => [rows[i]!.tenantId, r] as const))
}

const tenantOf = async (db: DB, tenantId: string) => (await db.select().from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1))[0]

/** The requester is told of the decision: an email and a notice of their own (dismissable, gone after 30 days). */
async function tell(c: Context<{ Bindings: Env }>, db: DB, r: Row, en: { subject: string; text: string }, ms: ReturnType<typeof MAIL_MS.extensionDeclined>) {
  if (!r.requestedBy) return
  const [u] = await db.select({ email: users.email }).from(users).where(eq(users.userId, r.requestedBy)).limit(1)
  await db.insert(tenantNotices).values({ tenantId: r.tenantId, userId: r.requestedBy, kind: 'contract_request', body: en.text, expiresAt: new Date(Date.now() + NOTICE_DAYS * 86_400_000) })
  if (u?.email) await sendMail(c.env, { to: u.email, subject: en.subject, text: en.text, ms }).catch((err: unknown) => console.error('extension mail', err))
}

// ── GET /:tenantId/contract-requests — The tenant's requests, latest first (its Tenant Superadmin; the Platform Superadmin) ──
router.get(
  '/:tenantId/contract-requests',
  authMiddleware,
  (c, next) => (c.get('user').role === 'superadmin' ? requirePlatformSuperadmin : requireTenantSuperadmin)(c, next),
  async (c) => {
    const db = getDb(c.env)
    const rows = await db.select().from(contractRequests).where(eq(contractRequests.tenantId, c.req.param('tenantId')))
      .orderBy(descPg(contractRequests.createdAt)).limit(20)
    return c.json({ requests: await out(db, rows) })
  },
)

// ── POST /:tenantId/contract-requests — Ask for a later last day (the tenant's Tenant Superadmin) ──
router.post(
  '/:tenantId/contract-requests',
  authMiddleware,
  requireTenantSuperadmin,
  zValidator('json', z.object({ requested_end: z.string(), message: z.string().max(1000).optional() }).strict()),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId } = c.req.param()
    const me = c.get('user')
    const { requested_end: end, message } = c.req.valid('json')
    const t = await tenantOf(db, tenantId)
    if (!t) return c.json({ detail: 'Tenant not found' }, 404)
    if (!t.contractEnd) return c.json({ detail: 'Your contract has no end date: there is nothing to extend.' }, 409)
    if (!isContractDate(end)) return c.json({ detail: 'Dates are written YYYY-MM-DD.' }, 400)
    if (end <= t.contractEnd) return c.json({ detail: `Ask for a last day after the current one (${contractDateText(t.contractEnd)}).` }, 400)
    if (end > addDays(malaysiaDate(), MAX_YEARS_DAYS)) return c.json({ detail: 'Ask for a last day at most 5 years ahead.' }, 400)
    const note = message?.trim() || null
    let row: Row | undefined
    try {
      [row] = await db.insert(contractRequests).values({ tenantId, requestedBy: me.userId, requestedEnd: end, currentEnd: t.contractEnd, message: note }).returning()
    } catch (err) {
      if (isUniqueViolation(err)) return c.json({ detail: 'A request is already waiting for the platform administrator.' }, 409)
      if (isFkViolation(err)) return c.json({ detail: 'Tenant not found' }, 404)
      throw err
    }
    await audit(db, c, { userId: me.userId, tenantId, actionType: 'contract.extension_requested', targetEntity: row!.requestId, newState: { from: t.contractEnd, to: end } })

    // the platform superadmins (English: platform staff)
    const admins = await db.select({ email: users.email }).from(users).where(and(eq(users.role, 'superadmin'), eq(users.isActive, true)))
    const text = [
      `${me.username ?? 'The Tenant Superadmin'} of ${t.name} asks to extend the contract.`,
      `Current last day: ${contractDateText(t.contractEnd)}. Asked for: ${contractDateText(end)}.`,
      note ? `Message: ${note}` : 'No message.',
      'Agree the terms with them, then approve or decline the request on the Tenants page.',
    ].join('\n\n')
    for (const a of admins) {
      if (a.email) await sendMail(c.env, { to: a.email, subject: `Contract extension request: ${t.name}`, text }).catch((err: unknown) => console.error('extension mail', err))
    }
    return c.json({ request: (await out(db, [row!]))[0] }, 201)
  },
)

// ── POST /:tenantId/contract-requests/:requestId/withdraw — Withdraw an open request (the tenant's Tenant Superadmin) ──
router.post('/:tenantId/contract-requests/:requestId/withdraw', authMiddleware, requireTenantSuperadmin, async (c) => {
  const db = getDb(c.env)
  const { tenantId, requestId } = c.req.param()
  const [r] = await db.select().from(contractRequests).where(and(eq(contractRequests.requestId, requestId), eq(contractRequests.tenantId, tenantId))).limit(1)
  if (!r) return c.json(NOT_FOUND, 404)
  const [done] = await db.update(contractRequests).set({ status: 'withdrawn', decidedBy: c.get('user').userId, decidedAt: new Date() })
    .where(and(eq(contractRequests.requestId, requestId), eq(contractRequests.status, 'open'))).returning()
  if (!done) return c.json({ detail: 'Only a waiting request can be withdrawn.' }, 409)
  await audit(db, c, { userId: c.get('user').userId, tenantId, actionType: 'contract.extension_withdrawn', targetEntity: requestId })
  return c.json({ ok: true })
})

// ── POST /:tenantId/contract-requests/:requestId/approve — Set the new last day (Platform Superadmin) ──
// contract_end defaults to the day asked for; another may be agreed (longer or shorter).
router.post(
  '/:tenantId/contract-requests/:requestId/approve',
  authMiddleware,
  requirePlatformSuperadmin,
  zValidator('json', z.object({ contract_end: z.string().optional(), note: z.string().max(1000).optional() }).strict()),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId, requestId } = c.req.param()
    const body = c.req.valid('json')
    const [r] = await db.select().from(contractRequests).where(and(eq(contractRequests.requestId, requestId), eq(contractRequests.tenantId, tenantId))).limit(1)
    if (!r) return c.json(NOT_FOUND, 404)
    if (r.status !== 'open') return c.json({ detail: 'This request was already decided.' }, 409)
    const end = body.contract_end ?? r.requestedEnd
    if (!isContractDate(end)) return c.json({ detail: 'Dates are written YYYY-MM-DD.' }, 400)
    if (end < malaysiaDate()) return c.json({ detail: 'The new last day must be today or later.' }, 400)
    const t = await tenantOf(db, tenantId)
    if (!t || t.deletedAt) return c.json({ detail: 'Tenant not found' }, 404)
    const note = body.note?.trim() || null

    const [done] = await db.update(contractRequests).set({ status: 'approved', decidedBy: c.get('user').userId, decidedAt: new Date(), approvedEnd: end, decisionNote: note })
      .where(and(eq(contractRequests.requestId, requestId), eq(contractRequests.status, 'open'))).returning()
    if (!done) return c.json({ detail: 'This request was already decided.' }, 409)
    const ch = contractChange(t, t.contractStart, end)
    await db.update(tenants).set(ch.set).where(eq(tenants.tenantId, tenantId))
    await audit(db, c, {
      userId: c.get('user').userId, tenantId, actionType: 'tenant.contract', targetEntity: tenantId,
      previousState: { start: t.contractStart, end: t.contractEnd }, newState: { start: t.contractStart, end, reactivated: ch.reactivated, deletion_cancelled: ch.deletionCancelled, request: requestId },
    })
    await audit(db, c, { userId: c.get('user').userId, tenantId, actionType: 'contract.extension_approved', targetEntity: requestId, newState: { asked: r.requestedEnd, set: end, note } })
    const text = `Your request to extend ${t.name}'s contract was approved. The last day is now ${contractDateText(end)}.${note ? ` Note from the platform administrator: ${note}` : ''}`
    await tell(c, db, done, { subject: 'Contract extension approved', text }, MAIL_MS.extensionApproved(contractDateText(end)))
    return c.json({ request: (await out(db, [done]))[0], contract_end: end, reactivated: ch.reactivated })
  },
)

// ── POST /:tenantId/contract-requests/:requestId/decline — Decline with a note (Platform Superadmin) ──
router.post(
  '/:tenantId/contract-requests/:requestId/decline',
  authMiddleware,
  requirePlatformSuperadmin,
  zValidator('json', z.object({ note: z.string().max(1000) }).strict()),
  async (c) => {
    const db = getDb(c.env)
    const { tenantId, requestId } = c.req.param()
    const note = c.req.valid('json').note.trim()
    if (!note) return c.json({ detail: 'Say why, so the tenant knows what to do next.' }, 400)
    const [r] = await db.select().from(contractRequests).where(and(eq(contractRequests.requestId, requestId), eq(contractRequests.tenantId, tenantId))).limit(1)
    if (!r) return c.json(NOT_FOUND, 404)
    const [done] = await db.update(contractRequests).set({ status: 'declined', decidedBy: c.get('user').userId, decidedAt: new Date(), decisionNote: note })
      .where(and(eq(contractRequests.requestId, requestId), eq(contractRequests.status, 'open'))).returning()
    if (!done) return c.json({ detail: 'This request was already decided.' }, 409)
    await audit(db, c, { userId: c.get('user').userId, tenantId, actionType: 'contract.extension_declined', targetEntity: requestId, newState: { note } })
    const t = await tenantOf(db, tenantId)
    const text = `Your request to extend ${t?.name ?? 'your organisation'}'s contract was declined. Note from the platform administrator: ${note}`
    await tell(c, db, done, { subject: 'Contract extension declined', text }, MAIL_MS.extensionDeclined())
    return c.json({ request: (await out(db, [done]))[0] })
  },
)

export default router
