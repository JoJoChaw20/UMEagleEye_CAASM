// The Frameworks page (docs/plans/2026-11-29-frameworks-pdpa-bm.md): each framework's organisation-level
// requirements with the live figure UMEagleEye holds for them (lib/frameworks/*, services/frameworkMeasures.ts).
// Read with the Reports permission: it is a report on the organisation, not a list of devices. The PDPA tab
// also has the systems to review for personal data (lib/personalData.ts) and the DPO record (lib/breach.ts).
import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, eq, sql } from 'drizzle-orm'
import { inService } from '../lib/assetLifecycle'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { assets, tenants } from '../db/schema.d1'
import { evaluateFramework, type Framework } from '../lib/frameworks/measures'
import { RMIT_ORG } from '../lib/frameworks/rmitOrg'
import { PDPA } from '../lib/frameworks/pdpa'
import { ISO27001 } from '../lib/frameworks/iso27001'
import { readDpo } from '../lib/breach'
import { personalDataReasons, portsOf } from '../lib/personalData'
import { audit } from '../services/audit'
import { clearFrameworkCache, frameworkMeasures } from '../services/frameworkMeasures'

const FRAMEWORKS: Record<string, Framework> = { rmit: RMIT_ORG, pdpa: PDPA, iso27001: ISO27001 }
const NO_TENANT = '00000000-0000-0000-0000-000000000000'

const router = new Hono<{ Bindings: Env }>()
router.use('*', authMiddleware, requireAction('report.view'))

/** A tenant user's own tenant; the Platform Superadmin's chosen one (or all). */
function scopeOf(c: { get: (k: 'user') => { role: string; tenantId?: string }; req: { query: (k: string) => string | undefined } }): string | undefined {
  const user = c.get('user')
  if (user.role !== 'superadmin') return user.tenantId ?? NO_TENANT
  const t = c.req.query('tenant_id')
  return t && z.string().uuid().safeParse(t).success ? t : undefined
}

router.get('/', (c) => c.json({ frameworks: Object.values(FRAMEWORKS).map((f) => ({ id: f.id, title: f.title })) }))

// ── PDPA: systems to review for personal data ── unmarked assets lib/personalData.ts finds a reason for, and
// the marked ones, so a person can confirm or change each (PUT /assets/:id/personal-data)
router.get('/pdpa/systems', requireAction('asset.view'), async (c) => {
  const db = getDb(c.env)
  const tenantId = scopeOf(c)
  const rows = await db.select({
    asset_id: assets.assetId, hostname: assets.hostname, ip: assets.ipAddress, device_type: assets.deviceType,
    vendor: assets.hardwareVendor, // SQLite's -> gives JSON text where Postgres gave the value
    ports: sql<unknown>`${assets.osInfo}->'ports'`.mapWith((v) => (typeof v === 'string' ? JSON.parse(v) : v)), personal_data: assets.personalData,
    personal_data_at: assets.personalDataAt,
  }).from(assets).where(and(tenantId ? eq(assets.tenantId, tenantId) : undefined, inService())).limit(5000)
  const withReasons = rows.map(({ ports, ...r }) => ({
    ...r, reasons: personalDataReasons({ hostname: r.hostname, deviceType: r.device_type, vendor: r.vendor, ports: portsOf(ports) }),
  }))
  const byName = (a: { hostname: string | null; ip: string | null }, b: { hostname: string | null; ip: string | null }) =>
    (a.hostname ?? a.ip ?? '').localeCompare(b.hostname ?? b.ip ?? '')
  return c.json({
    suggestions: withReasons.filter((r) => r.personal_data == null && r.reasons.length).sort(byName).slice(0, 200),
    marked: withReasons.filter((r) => r.personal_data === 'personal' || r.personal_data === 'sensitive').sort(byName).slice(0, 200),
  })
})

// ── PDPA s.12A: the DPO record ── read by anyone who sees the page; written by the Tenant Superadmin
router.get('/pdpa/dpo', async (c) => {
  const tenantId = scopeOf(c)
  if (!tenantId) return c.json({ dpo: null })
  const [t] = await getDb(c.env).select({ dpo: tenants.dpo }).from(tenants).where(eq(tenants.tenantId, tenantId)).limit(1)
  return c.json({ dpo: readDpo(t?.dpo) })
})

const dpoSchema = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('appointed'),
    name: z.string().trim().min(1).max(120),
    email: z.string().trim().email().max(200),
    registered_on: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
  }),
  z.object({ status: z.literal('not_required'), reason: z.string().trim().min(3).max(1000) }),
])

router.put('/pdpa/dpo', zValidator('json', dpoSchema), async (c) => {
  const user = c.get('user')
  if (user.role !== 'tenant_superadmin' || !user.tenantId) return c.json({ detail: 'Only the Tenant Superadmin records the DPO' }, 403)
  const body = c.req.valid('json')
  const record = body.status === 'appointed'
    ? { status: 'appointed', name: body.name, email: body.email, registered_on: body.registered_on ?? null }
    : { status: 'not_required', reason: body.reason }
  const db = getDb(c.env)
  const [before] = await db.select({ dpo: tenants.dpo }).from(tenants).where(eq(tenants.tenantId, user.tenantId)).limit(1)
  await db.update(tenants).set({ dpo: record }).where(eq(tenants.tenantId, user.tenantId))
  await audit(db, c, { userId: user.userId, tenantId: user.tenantId, actionType: 'pdpa.dpo.update', targetEntity: user.tenantId, previousState: before?.dpo ?? null, newState: record })
  clearFrameworkCache(user.tenantId)
  return c.json({ dpo: readDpo(record) })
})

router.get('/:framework', async (c) => {
  const f = FRAMEWORKS[c.req.param('framework')]
  if (!f) return c.json({ detail: 'No such framework' }, 404)
  try {
    const now = new Date()
    const m = await frameworkMeasures(c.env.KV_CACHE, getDb(c.env), scopeOf(c), now)
    return c.json(evaluateFramework(f, m, now))
  } catch (err) {
    console.error('frameworks GET error:', err)
    return c.json({ detail: 'Could not gather the figures' }, 500)
  }
})

export default router
