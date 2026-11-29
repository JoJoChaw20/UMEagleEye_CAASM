// The Frameworks page (docs/plans/2026-11-29-frameworks-pdpa-bm.md): each framework's organisation-level
// requirements with the live figure UMEagleEye holds for them (lib/frameworks/*, services/frameworkMeasures.ts).
// Read with the Reports permission: it is a report on the organisation, not a list of devices.
import { Hono } from 'hono'
import { z } from 'zod'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { evaluateFramework, type Framework } from '../lib/frameworks/measures'
import { RMIT_ORG } from '../lib/frameworks/rmitOrg'
import { frameworkMeasures } from '../services/frameworkMeasures'

const FRAMEWORKS: Record<string, Framework> = { rmit: RMIT_ORG }

const router = new Hono<{ Bindings: Env }>()
router.use('*', authMiddleware, requireAction('report.view'))

/** A tenant user's own tenant; the Platform Superadmin's chosen one (or all). */
function scopeOf(c: { get: (k: 'user') => { role: string; tenantId?: string }; req: { query: (k: string) => string | undefined } }): string | undefined {
  const user = c.get('user')
  if (user.role !== 'superadmin') return user.tenantId ?? '00000000-0000-0000-0000-000000000000'
  const t = c.req.query('tenant_id')
  return t && z.string().uuid().safeParse(t).success ? t : undefined
}

router.get('/', (c) => c.json({ frameworks: Object.values(FRAMEWORKS).map((f) => ({ id: f.id, title: f.title })) }))

router.get('/:framework', async (c) => {
  const f = FRAMEWORKS[c.req.param('framework')]
  if (!f) return c.json({ detail: 'No such framework' }, 404)
  try {
    const now = new Date()
    const m = await frameworkMeasures(c.env.KV_CACHE, getDb(c.env.DATABASE_URL), scopeOf(c), now)
    return c.json(evaluateFramework(f, m, now))
  } catch (err) {
    console.error('frameworks GET error:', err)
    return c.json({ detail: 'Could not gather the figures' }, 500)
  }
})

export default router
