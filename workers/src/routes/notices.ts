// In-app notices of the caller's tenant (ownership changes, transfer requests, checklists).
import { Hono } from 'hono'
import { and, eq, gt, isNull, or } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware } from '../middleware/auth'
import { getDb } from '../db/client'
import { NOW_ISO, descPg } from '../db/d1Sql'
import { tenantNotices, tenants } from '../db/schema.d1'
import { contractNotice, contractStage, malaysiaDate } from '../../../frontend/src/utils/tenantContract.js'
import { noticeVisible } from '../lib/notices'

const router = new Hono<{ Bindings: Env }>()

// Both routes act only on the caller's own tenant and own notices (listed in SELF_SERVICE, lib/routeGuard.test.ts).

// ── GET / — The caller's unexpired, undismissed notices: tenant-wide ones plus their own ──
// First, while the tenant's contract is ending or in its grace, a notice made from its end date (not stored, not
// dismissable: it goes when the contract is renewed; frontend/src/utils/tenantContract.js has the rule).
router.get('/', authMiddleware, async (c) => {
  try {
    const me = c.get('user')
    if (!me.tenantId) return c.json([])
    const db = getDb(c.env)
    const rows = await db.select().from(tenantNotices)
      .where(and(
        eq(tenantNotices.tenantId, me.tenantId), isNull(tenantNotices.dismissedAt),
        or(isNull(tenantNotices.expiresAt), gt(tenantNotices.expiresAt, NOW_ISO)),
        or(isNull(tenantNotices.userId), eq(tenantNotices.userId, me.userId)),
      ))
      .orderBy(descPg(tenantNotices.createdAt)).limit(100)
    const now = new Date()
    const [t] = await db.select({ end: tenants.contractEnd }).from(tenants).where(eq(tenants.tenantId, me.tenantId)).limit(1)
    const body = contractNotice(contractStage(t?.end ?? null, malaysiaDate(now)))
    const contract = body ? [{ notice_id: 'contract', kind: 'contract', body, created_at: null, expires_at: null, personal: false }] : []
    return c.json([...contract, ...rows.filter((r) => noticeVisible(r, me, now)).map((r) => ({
      notice_id: r.noticeId, kind: r.kind, body: r.body, created_at: r.createdAt,
      expires_at: r.expiresAt, personal: r.userId !== null,
    }))])
  } catch (err) {
    console.error('notices list error:', err)
    return c.json({ detail: 'Failed to load notices' }, 500)
  }
})

// ── POST /:id/dismiss — Dismiss one of the caller's own notices (tenant-wide ones expire instead) ──
router.post('/:id/dismiss', authMiddleware, async (c) => {
  try {
    const me = c.get('user')
    const id = c.req.param('id')
    const NOT_FOUND = { detail: 'Notice not found' }
    if (!me.tenantId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) return c.json(NOT_FOUND, 404)
    const db = getDb(c.env)
    const rows = await db.update(tenantNotices).set({ dismissedAt: new Date() })
      .where(and(
        eq(tenantNotices.noticeId, id), eq(tenantNotices.userId, me.userId), eq(tenantNotices.tenantId, me.tenantId),
        isNull(tenantNotices.dismissedAt),
      )).returning({ noticeId: tenantNotices.noticeId })
    if (!rows.length) return c.json(NOT_FOUND, 404)
    return c.json({ ok: true })
  } catch (err) {
    console.error('notice dismiss error:', err)
    return c.json({ detail: 'Failed to dismiss the notice' }, 500)
  }
})

export default router
