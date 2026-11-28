// What connected tools say about the inventory (services/sourceChecks.ts), for anyone who may view
// assets: the counts and the share confirmed by a tool, the records no asset matches ("listed only"),
// and every tool's view of one asset. Managing the connections is routes/integrations.ts.
import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, eq } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { assets } from '../db/schema'
import { linkedRecords, listedOnly, sourceSummary } from '../services/sourceChecks'

const router = new Hono<{ Bindings: Env }>()
router.use('*', authMiddleware, requireAction('asset.view'))

/** A tenant user's own tenant; the Platform Superadmin's chosen one (or all). */
function scopeOf(c: { get: (k: 'user') => { role: string; tenantId?: string }; req: { query: (k: string) => string | undefined } }): string | undefined {
  const user = c.get('user')
  if (user.role !== 'superadmin') return user.tenantId ?? '00000000-0000-0000-0000-000000000000'
  const t = c.req.query('tenant_id')
  return t && z.string().uuid().safeParse(t).success ? t : undefined
}

router.get('/summary', async (c) => c.json(await sourceSummary(getDb(c.env.DATABASE_URL), scopeOf(c))))

const listedQuery = z.object({
  status: z.enum(['in_use', 'not_in_use']).optional(),
  computers: z.enum(['1']).optional(),
  search: z.string().trim().max(100).optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(200).default(50),
})

router.get('/listed', zValidator('query', listedQuery), async (c) => {
  const q = c.req.valid('query')
  const r = await listedOnly(getDb(c.env.DATABASE_URL), scopeOf(c), {
    status: q.status, computers: q.computers === '1', search: q.search || undefined, page: q.page, limit: q.limit,
  })
  return c.json({ ...r, page: q.page, limit: q.limit })
})

router.get('/asset/:assetId', zValidator('param', z.object({ assetId: z.string().uuid() })), async (c) => {
  const db = getDb(c.env.DATABASE_URL)
  const { assetId } = c.req.valid('param')
  const tenantId = scopeOf(c)
  const [asset] = await db.select({ assetId: assets.assetId }).from(assets)
    .where(and(eq(assets.assetId, assetId), tenantId ? eq(assets.tenantId, tenantId) : undefined)).limit(1)
  if (!asset) return c.json({ detail: 'Asset not found' }, 404)
  const linked = (await linkedRecords(db, [assetId])).get(assetId) ?? []
  return c.json({
    sources: linked.map((r) => ({
      record_id: r.recordId, integration_id: r.integrationId, integration_name: r.integrationName, kind: r.kind,
      matched_by: r.matchedBy, changed_at: r.changedAt, data: r.data,
    })),
  })
})

export default router
