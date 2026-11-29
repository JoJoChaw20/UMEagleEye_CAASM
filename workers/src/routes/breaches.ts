// The PDPA breach register (Act 709 s.12B; Guideline on Data Breach Notification para 14): every personal data
// breach, notified or not, with the guideline's minimum contents and the notice deadlines (lib/breach.ts).
// View: breach.view; add and update: breach.edit. An entry can be deleted only after its 2-year retention.
// Every change is audited. UMEagleEye records what a person decides; it never decides a breach happened.
import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, desc, eq } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb, type DB } from '../db/client'
import { assets, breachRegister, events } from '../db/schema'
import { HARM_CRITERIA, breachDeadlines, harmCriteriaOf, mayDelete } from '../lib/breach'
import { audit } from '../services/audit'
import { clearFrameworkCache } from '../services/frameworkMeasures'

const router = new Hono<{ Bindings: Env }>()
router.use('*', authMiddleware)

const NO_TENANT = '00000000-0000-0000-0000-000000000000'
type User = { role: string; tenantId?: string; userId: string }

/** A tenant user's own tenant; the Platform Superadmin's chosen one (or all, read only). */
function scopeOf(user: User, picked: string | undefined): string | undefined {
  if (user.role !== 'superadmin') return user.tenantId ?? NO_TENANT
  return picked && z.string().uuid().safeParse(picked).success ? picked : undefined
}

type Row = typeof breachRegister.$inferSelect
const criteriaOf = (r: Row) => (Array.isArray(r.harmCriteria) ? r.harmCriteria as string[] : [])

function present(r: Row & { hostname?: string | null; eventType?: string | null }, now = new Date()) {
  const facts = { ...r, harmCriteria: criteriaOf(r) }
  return {
    breach_id: r.breachId, tenant_id: r.tenantId, event_id: r.eventId, event_type: r.eventType ?? null,
    asset_id: r.assetId, asset_hostname: r.hostname ?? null,
    title: r.title, aware_at: r.awareAt, occurred_at: r.occurredAt, root_cause: r.rootCause, data_types: r.dataTypes,
    sensitive: r.sensitive, people_affected: r.peopleAffected, records_affected: r.recordsAffected,
    system_involved: r.systemInvolved, consequences: r.consequences, chronology: r.chronology, containment: r.containment,
    harm_criteria: criteriaOf(r), criteria_applying: harmCriteriaOf(facts),
    commissioner_notified_at: r.commissionerNotifiedAt, commissioner_ref: r.commissionerRef,
    subjects_notified_at: r.subjectsNotifiedAt, no_notice_reason: r.noNoticeReason,
    created_at: r.createdAt, updated_at: r.updatedAt,
    deadlines: breachDeadlines(facts, now),
    may_delete: mayDelete(facts, now),
  }
}

async function listRows(db: DB, tenantId: string | undefined) {
  return db.select({ r: breachRegister, hostname: assets.hostname, eventType: events.eventType })
    .from(breachRegister)
    .leftJoin(assets, eq(assets.assetId, breachRegister.assetId))
    .leftJoin(events, eq(events.eventId, breachRegister.eventId))
    .where(tenantId ? eq(breachRegister.tenantId, tenantId) : undefined)
    .orderBy(desc(breachRegister.awareAt))
    .limit(1000)
}

router.get('/', requireAction('breach.view'), async (c) => {
  const user = c.get('user') as User
  const rows = await listRows(getDb(c.env.DATABASE_URL), scopeOf(user, c.req.query('tenant_id')))
  const now = new Date()
  return c.json({ items: rows.map(({ r, hostname, eventType }) => present({ ...r, hostname, eventType }, now)), criteria: HARM_CRITERIA })
})

// The register as a CSV file, for the Commissioner when asked (G 14.3) or for the organisation's own records
router.get('/export.csv', requireAction('breach.view'), async (c) => {
  const user = c.get('user') as User
  const rows = await listRows(getDb(c.env.DATABASE_URL), scopeOf(user, c.req.query('tenant_id')))
  const cols: [string, (p: ReturnType<typeof present>) => unknown][] = [
    ['Title', (p) => p.title], ['Became aware', (p) => p.aware_at], ['Occurred', (p) => p.occurred_at],
    ['Root cause', (p) => p.root_cause], ['Types of personal data', (p) => p.data_types], ['Sensitive data', (p) => (p.sensitive ? 'yes' : 'no')],
    ['People affected (estimate)', (p) => p.people_affected], ['Records affected (estimate)', (p) => p.records_affected],
    ['System involved', (p) => p.system_involved ?? p.asset_hostname], ['Likely consequences', (p) => p.consequences],
    ['Chronology', (p) => p.chronology], ['Containment and recovery', (p) => p.containment],
    ['Significant-harm criteria', (p) => p.criteria_applying.map((k) => HARM_CRITERIA.find((x) => x.key === k)?.label ?? k).join('; ')],
    ['Commissioner notified', (p) => p.commissioner_notified_at], ['Commissioner reference', (p) => p.commissioner_ref],
    ['Affected people notified', (p) => p.subjects_notified_at], ['Reason for not notifying', (p) => p.no_notice_reason],
    ['Keep until', (p) => p.deadlines.keep_until],
  ]
  const cell = (v: unknown) => {
    const s = v == null ? '' : v instanceof Date ? v.toISOString() : String(v)
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
  }
  const now = new Date()
  const lines = [cols.map(([h]) => h).join(','), ...rows.map(({ r, hostname, eventType }) => {
    const p = present({ ...r, hostname, eventType }, now)
    return cols.map(([, get]) => cell(get(p))).join(',')
  })]
  return new Response(`﻿${lines.join('\r\n')}\r\n`, {
    headers: { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="breach-register-${now.toISOString().slice(0, 10)}.csv"` },
  })
})

// What an alert suggests for a new entry: the system, and the alert's first sighting as when it became known
router.get('/prefill', requireAction('breach.edit'), zValidator('query', z.object({ event_id: z.string().uuid() })), async (c) => {
  const user = c.get('user') as User
  const db = getDb(c.env.DATABASE_URL)
  const [e] = await db.select({ eventId: events.eventId, eventType: events.eventType, firstSeen: events.firstSeen, details: events.details,
    assetId: assets.assetId, hostname: assets.hostname, ip: assets.ipAddress, tenantId: assets.tenantId, personalData: assets.personalData })
    .from(events).innerJoin(assets, eq(assets.assetId, events.assetId)).where(eq(events.eventId, c.req.valid('query').event_id)).limit(1)
  if (!e || e.tenantId !== user.tenantId) return c.json({ detail: 'Alert not found' }, 404)
  const name = e.hostname ?? e.ip
  return c.json({
    event_id: e.eventId, asset_id: e.assetId, aware_at: e.firstSeen,
    title: `Possible personal data breach on ${name}`,
    system_involved: name,
    sensitive: e.personalData === 'sensitive',
    chronology: `${new Date(e.firstSeen).toISOString().slice(0, 16).replace('T', ' ')} UTC: UMEagleEye alert (${e.eventType.replace(/_/g, ' ')}) on ${name}.`,
  })
})

const date = z.string().datetime({ offset: true }).or(z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/))
const text = (max = 4000) => z.string().trim().max(max).nullable().optional()
const entrySchema = z.object({
  event_id: z.string().uuid().nullable().optional(),
  asset_id: z.string().uuid().nullable().optional(),
  title: z.string().trim().min(3).max(200),
  aware_at: date,
  occurred_at: date.nullable().optional(),
  root_cause: text(), data_types: text(1000),
  sensitive: z.boolean().default(false),
  people_affected: z.number().int().min(0).max(1e9).nullable().optional(),
  records_affected: z.number().int().min(0).max(1e10).nullable().optional(),
  system_involved: text(500), consequences: text(), chronology: text(8000), containment: text(),
  harm_criteria: z.array(z.enum(HARM_CRITERIA.map((h) => h.key) as [string, ...string[]])).max(5).default([]),
  commissioner_notified_at: date.nullable().optional(),
  commissioner_ref: text(100),
  subjects_notified_at: date.nullable().optional(),
  no_notice_reason: text(2000),
})

const toDate = (v: string | null | undefined) => (v == null ? null : new Date(v))
const columnsOf = (b: z.infer<typeof entrySchema>) => ({
  eventId: b.event_id ?? null, assetId: b.asset_id ?? null, title: b.title,
  awareAt: new Date(b.aware_at), occurredAt: toDate(b.occurred_at),
  rootCause: b.root_cause || null, dataTypes: b.data_types || null, sensitive: b.sensitive,
  peopleAffected: b.people_affected ?? null, recordsAffected: b.records_affected ?? null,
  systemInvolved: b.system_involved || null, consequences: b.consequences || null, chronology: b.chronology || null,
  containment: b.containment || null, harmCriteria: b.harm_criteria,
  commissionerNotifiedAt: toDate(b.commissioner_notified_at), commissionerRef: b.commissioner_ref || null,
  subjectsNotifiedAt: toDate(b.subjects_notified_at), noNoticeReason: b.no_notice_reason || null,
})

/** The alert and asset an entry names must be the tenant's own. */
async function linksOk(db: DB, tenantId: string, eventId?: string | null, assetId?: string | null): Promise<boolean> {
  if (eventId) {
    const [e] = await db.select({ t: assets.tenantId }).from(events).innerJoin(assets, eq(assets.assetId, events.assetId)).where(eq(events.eventId, eventId)).limit(1)
    if (e?.t !== tenantId) return false
  }
  if (assetId) {
    const [a] = await db.select({ t: assets.tenantId }).from(assets).where(eq(assets.assetId, assetId)).limit(1)
    if (a?.t !== tenantId) return false
  }
  return true
}

router.post('/', requireAction('breach.edit'), zValidator('json', entrySchema), async (c) => {
  const user = c.get('user') as User
  const tenantId = user.tenantId!
  const body = c.req.valid('json')
  const db = getDb(c.env.DATABASE_URL)
  if (!(await linksOk(db, tenantId, body.event_id, body.asset_id))) return c.json({ detail: 'The alert or asset is not in your organisation' }, 400)
  const [row] = await db.insert(breachRegister).values({ ...columnsOf(body), tenantId, createdBy: user.userId }).returning()
  await audit(db, c, { userId: user.userId, tenantId, actionType: 'breach.create', targetEntity: row!.breachId, newState: { title: row!.title, aware_at: row!.awareAt } })
  clearFrameworkCache(tenantId)
  return c.json(present(row!), 201)
})

router.patch('/:id', requireAction('breach.edit'), zValidator('json', entrySchema), async (c) => {
  const user = c.get('user') as User
  const tenantId = user.tenantId!
  const id = c.req.param('id')
  if (!z.string().uuid().safeParse(id).success) return c.json({ detail: 'Not found' }, 404)
  const body = c.req.valid('json')
  const db = getDb(c.env.DATABASE_URL)
  const [before] = await db.select().from(breachRegister).where(and(eq(breachRegister.breachId, id), eq(breachRegister.tenantId, tenantId))).limit(1)
  if (!before) return c.json({ detail: 'Not found' }, 404)
  if (!(await linksOk(db, tenantId, body.event_id, body.asset_id))) return c.json({ detail: 'The alert or asset is not in your organisation' }, 400)
  const [row] = await db.update(breachRegister).set({ ...columnsOf(body), updatedAt: new Date() }).where(eq(breachRegister.breachId, id)).returning()
  await audit(db, c, { userId: user.userId, tenantId, actionType: 'breach.update', targetEntity: id,
    previousState: present(before), newState: present(row!) })
  clearFrameworkCache(tenantId)
  return c.json(present(row!))
})

router.delete('/:id', requireAction('breach.edit'), async (c) => {
  const user = c.get('user') as User
  const tenantId = user.tenantId!
  const id = c.req.param('id')
  if (!z.string().uuid().safeParse(id).success) return c.json({ detail: 'Not found' }, 404)
  const db = getDb(c.env.DATABASE_URL)
  const [row] = await db.select().from(breachRegister).where(and(eq(breachRegister.breachId, id), eq(breachRegister.tenantId, tenantId))).limit(1)
  if (!row) return c.json({ detail: 'Not found' }, 404)
  const p = present(row)
  if (!p.may_delete) return c.json({ detail: `Kept until ${p.deadlines.keep_until.slice(0, 10)}: the register must keep every breach at least 2 years` }, 409)
  await db.delete(breachRegister).where(eq(breachRegister.breachId, id))
  await audit(db, c, { userId: user.userId, tenantId, actionType: 'breach.delete', targetEntity: id, previousState: p })
  clearFrameworkCache(tenantId)
  return c.json({ deleted: id })
})

export default router
