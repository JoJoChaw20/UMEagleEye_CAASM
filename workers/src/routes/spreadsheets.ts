// The organisation's own asset lists, uploaded from Excel (decision D2; lib/spreadsheet.ts). A spreadsheet
// is a connection of kind 'spreadsheet' whose records come from the file: the first upload adds its devices
// (or matches the ones UMEagleEye knows), a later version of the same file shows what is new, changed and
// gone before it is applied. Action asset.import, so it is not limited to the Tenant Superadmin as other
// connections are; the Integrations page lists spreadsheets with the other tools.
import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, desc, eq, isNull, sql } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { audit } from '../services/audit'
import { integrations } from '../db/schema'
import { MAX_FILE_BYTES, parseSpreadsheet } from '../lib/spreadsheet'
import { syncIntegration } from '../services/integrationSync'

const router = new Hono<{ Bindings: Env }>()
router.use('*', authMiddleware, requireAction('asset.import'))

const idParam = z.object({ id: z.string().uuid() })
const tenantOf = (c: { get: (k: 'user') => { tenantId?: string | null } }) => c.get('user').tenantId ?? null

router.get('/', async (c) => {
  const tenantId = tenantOf(c)
  if (!tenantId) return c.json({ spreadsheets: [] })
  const rows = await getDb(c.env.DATABASE_URL).select().from(integrations)
    .where(and(eq(integrations.tenantId, tenantId), eq(integrations.kind, 'spreadsheet'))).orderBy(desc(integrations.updatedAt))
  return c.json({ spreadsheets: rows.map((r) => ({
    spreadsheet_id: r.integrationId, name: r.name, last_upload_at: r.lastSyncAt, last_counts: r.lastCounts,
    file_name: (r.settings as { file_name?: string } | null)?.file_name ?? null,
  })) })
})

// A new spreadsheet, empty until its first upload is applied. A name already used (any case) is that list:
// two lists called "Asset list" would each add the same devices and could not be told apart.
router.post('/', zValidator('json', z.object({ name: z.string().trim().min(1).max(100) })), async (c) => {
  const user = c.get('user')
  const tenantId = tenantOf(c)
  if (!tenantId) return c.json({ detail: 'Choose a tenant first' }, 400)
  const db = getDb(c.env.DATABASE_URL)
  const name = c.req.valid('json').name
  const [same] = await db.select({ id: integrations.integrationId, name: integrations.name }).from(integrations)
    .where(and(eq(integrations.tenantId, tenantId), eq(integrations.kind, 'spreadsheet'), sql`lower(${integrations.name}) = ${name.toLowerCase()}`)).limit(1)
  if (same) return c.json({ spreadsheet_id: same.id, name: same.name, existing: true })
  const [row] = await db.insert(integrations).values({
    tenantId, kind: 'spreadsheet', name, settings: {}, createAssets: true, createdBy: user.userId,
  }).returning()
  return c.json({ spreadsheet_id: row!.integrationId, name: row!.name, existing: false }, 201)
})

// A spreadsheet that was never applied (the person cancelled the first preview) can go again
router.delete('/:id', zValidator('param', idParam), async (c) => {
  const tenantId = tenantOf(c)
  const db = getDb(c.env.DATABASE_URL)
  const gone = await db.delete(integrations).where(and(eq(integrations.integrationId, c.req.valid('param').id),
    eq(integrations.tenantId, tenantId ?? ''), eq(integrations.kind, 'spreadsheet'), isNull(integrations.lastSyncAt))).returning({ id: integrations.integrationId })
  return gone.length ? c.json({ detail: 'Removed' }) : c.json({ detail: 'Only a spreadsheet never applied can be removed here; remove it on the Integrations page' }, 409)
})

const uploadSchema = z.object({
  csv: z.string().max(MAX_FILE_BYTES),
  file_name: z.string().max(200).optional(),
  // false: the preview (nothing written); true: apply it
  apply: z.boolean().default(false),
})

router.post('/:id/upload', zValidator('param', idParam), zValidator('json', uploadSchema), async (c) => {
  const user = c.get('user')
  const tenantId = tenantOf(c)
  const db = getDb(c.env.DATABASE_URL)
  const [row] = await db.select().from(integrations).where(and(eq(integrations.integrationId, c.req.valid('param').id),
    eq(integrations.tenantId, tenantId ?? ''), eq(integrations.kind, 'spreadsheet'))).limit(1)
  if (!row) return c.json({ detail: 'Spreadsheet not found' }, 404)
  const body = c.req.valid('json')
  const sheet = parseSpreadsheet(body.csv)
  const parse = { rows: sheet.rows, read: sheet.records.length, errors: sheet.errors.slice(0, 100), error_count: sheet.errors.length,
    columns: sheet.columns, ignored: sheet.ignored }
  // An empty or unreadable file never removes the devices of the previous version
  if (sheet.records.length === 0) return c.json({ detail: sheet.errors[0] ?? 'No rows were read', parse }, 400)
  const summary = await syncIntegration(c.env, db, row.integrationId, { records: sheet.records, dryRun: !body.apply })
  if (!summary.ok) return c.json({ detail: summary.error, parse }, 409)
  if (body.apply) {
    if (body.file_name) await db.update(integrations).set({ settings: { file_name: body.file_name } }).where(eq(integrations.integrationId, row.integrationId))
    await audit(db, c, { userId: user.userId, tenantId: row.tenantId, actionType: 'spreadsheet.upload', targetEntity: row.integrationId,
      newState: { file_name: body.file_name ?? null, rows: sheet.rows, ...summary } })
  }
  return c.json({ applied: body.apply, parse, summary })
})

export default router
