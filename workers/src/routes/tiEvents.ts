/**
 * UMEagleEye Workers — threat-intel events (MISP-style), mounted at /cti/events.
 *
 * An event groups indicators (attributes) an analyst wants to track: a phishing
 * campaign's domains, a malware family's hashes, the CVEs an advisory warns about.
 *
 * Who sees what:
 *   - a tenant sees its own events (drafts too) and published events shared with all
 *     tenants or published at platform level; superadmins see every event;
 *   - tenant superadmins and tenant admins write their tenant's events; superadmins
 *     write platform events (no tenant, visible to everyone); business owners read.
 *
 * Effect on alerts (services/threatIntel.ts eventAlertsSql): attributes of a PUBLISHED event
 * count for its own tenant (platform events: every tenant), except ones marked to_ids=false or on
 * the warninglist. An event shared with all tenants counts in another tenant only once that
 * tenant opts in: for every shared event (PUT /tenants/:id/shared-event-alerts) or for this one
 * (PUT /:id/alerts). Its alerts there say "Shared by <tenant>".
 * CVE attributes flag CVE alerts (services/threatIntel.ts); IP, domain, URL and
 * software attributes are matched against assets (services/iocMatch.ts). Hashes and
 * emails are kept for reference: no agent data can match them yet.
 */

import { Hono, type Context } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, eq, isNull, or, sql } from 'drizzle-orm'
import type { Env } from '../types'
import { authMiddleware, requireAction } from '../middleware/auth'
import { getDb } from '../db/client'
import { ascPg, descPg, inJson, jsonChunks, jx, rawStatement, rows as sqlRows } from '../db/d1Sql'
import { auditLogs, ctiIndicators, tenants, tiEventAlertChoices, tiEvents, users } from '../db/schema.d1'
import { IOC_TYPES, parseIocs, type IocType } from '../lib/iocParse'
import { WARNINGLIST_LABELS, warninglistOf } from '../lib/warninglist'
import { scopeForEvent } from '../services/threatIntel'
import { refreshIntelAlerts, type AlertChange } from '../services/iocMatch'
import { alertsHere, type AlertSetting } from '../lib/sharedEvents'
import { resolveSoftware, softwareName, techniqueIds, techniqueName } from '../lib/attack'

const app = new Hono<{ Bindings: Env }>()

const MAX_ATTRIBUTES_PER_ADD = 2000
const MAX_ATTRIBUTES_PER_EVENT = 10000

type DB = ReturnType<typeof getDb>
type User = { userId: string; role: string; tenantId?: string | null }
type EventRow = typeof tiEvents.$inferSelect

const isShared = (d: string) => d === 'all_tenants' || d === 'platform'

function canView(user: User, ev: EventRow): boolean {
  if (user.role === 'superadmin') return true
  if (ev.tenantId && ev.tenantId === user.tenantId) return true
  return ev.status === 'published' && isShared(ev.distribution)
}

/** Writers edit their own tenant's events. The action guard already refused platform superadmins. */
function canEdit(user: User, ev: EventRow): boolean {
  return !!ev.tenantId && ev.tenantId === user.tenantId
}

/** SQL: the events this user may see. */
function visibleWhere(user: User) {
  if (user.role === 'superadmin') return undefined
  return or(
    eq(tiEvents.tenantId, user.tenantId ?? '00000000-0000-0000-0000-000000000000'),
    and(eq(tiEvents.status, 'published'), inJson(tiEvents.distribution, ['all_tenants', 'platform'])),
  )
}

async function loadEvent(db: DB, id: string): Promise<EventRow | undefined> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) return undefined
  const [ev] = await db.select().from(tiEvents).where(eq(tiEvents.tiEventId, id)).limit(1)
  return ev
}

function eventOut(ev: EventRow, user: User, extra: Record<string, unknown> = {}) {
  return {
    event_id: ev.tiEventId,
    tenant_id: ev.tenantId,
    title: ev.title,
    description: ev.description,
    threat_level: ev.threatLevel,
    status: ev.status,
    distribution: ev.distribution,
    tags: ev.tags,
    malware_family: ev.malwareFamily,
    attack_software: ev.attackSoftware,
    attack_software_name: softwareName(ev.attackSoftware),
    attack_techniques: ((ev.attackTechniques as string[] | null) ?? []).map((id) => ({ id, name: techniqueName(id) })),
    created_by: ev.createdBy,
    created_at: ev.createdAt,
    updated_at: ev.updatedAt,
    published_at: ev.publishedAt,
    // loaded from an outside publisher (MyCERT, services/mycert.ts): its id there, the CVEs it says are
    // exploited, and its link, rating, kind and affected products
    origin: ev.origin,
    external_id: ev.externalId,
    exploited_cves: ev.exploitedCves ?? [],
    source_meta: ev.sourceMeta,
    can_edit: canEdit(user, ev),
    ...extra,
  }
}

function attributeOut(a: typeof ctiIndicators.$inferSelect) {
  return {
    attribute_id: a.indicatorId,
    type: a.indicatorType,
    value: a.value,
    to_ids: a.toIds,
    comment: a.comment,
    warning: a.warning,
    warning_label: a.warning ? WARNINGLIST_LABELS[a.warning] ?? a.warning : null,
    first_seen: a.firstSeen,
  }
}

function audit(db: DB, user: User, ev: EventRow, actionType: string, newState: unknown, previousState: unknown = null) {
  return db.insert(auditLogs).values({
    userId: user.userId, tenantId: ev.tenantId, actionType, targetEntity: ev.tiEventId,
    previousState: previousState as Record<string, unknown> | null, newState: newState as Record<string, unknown>,
  })
}

/** After a change that can affect alerts: refresh the CVE alerts and re-match the assets
 *  of whoever can see the event. Returns what changed, as the responses carry it. */
async function refreshAfter(db: DB, ev: EventRow, previousDistribution?: string) {
  return alertsOut(await refreshIntelAlerts(db, scopeForEvent(ev, previousDistribution)))
}

/** alerts_updated: the total (kept for older pages); alerts_change: its parts (services/iocMatch.ts). */
export const alertsOut = (ch: AlertChange | null) => ({ alerts_updated: ch?.total ?? 0, alerts_change: ch })
const NO_ALERTS = alertsOut(null)

/** The viewer tenant's default for shared events and its choices per event (lib/sharedEvents.ts). */
async function alertSetting(db: DB, user: User): Promise<AlertSetting> {
  if (!user.tenantId) return { tenantDefault: false, choices: new Map() }
  const [[t], rows] = await Promise.all([
    db.select({ on: tenants.sharedEventAlerts }).from(tenants).where(eq(tenants.tenantId, user.tenantId)).limit(1),
    db.select({ id: tiEventAlertChoices.tiEventId, alerts: tiEventAlertChoices.alerts })
      .from(tiEventAlertChoices).where(eq(tiEventAlertChoices.tenantId, user.tenantId)),
  ])
  return { tenantDefault: t?.on ?? false, choices: new Map(rows.map((r) => [r.id, r.alerts])) }
}

const eventBody = z.object({
  title: z.string().trim().min(3).max(200),
  description: z.string().max(5000).nullish(),
  threat_level: z.enum(['low', 'medium', 'high']).optional(),
  distribution: z.enum(['organisation', 'all_tenants', 'platform']).optional(),
  tags: z.array(z.string().trim().min(1).max(50)).max(20).optional(),
  malware_family: z.string().trim().max(120).nullish(),
  attack_techniques: z.array(z.string().trim().max(20)).max(100).optional(),
})

/** The event's ATT&CK columns from a request body (undefined = not in the body). */
export function attackFields(body: { malware_family?: string | null; attack_techniques?: string[] }) {
  const out: Partial<Pick<EventRow, 'malwareFamily' | 'attackSoftware' | 'attackTechniques'>> = {}
  if (body.malware_family !== undefined) {
    const family = body.malware_family?.trim() || null
    out.malwareFamily = family
    out.attackSoftware = family ? resolveSoftware([family]) : null
  }
  if (body.attack_techniques !== undefined) {
    const ids = techniqueIds(body.attack_techniques)      // ids ATT&CK does not have are dropped
    out.attackTechniques = ids.length ? ids : null
  }
  return out
}

/** Attribute rows carry their event's ATT&CK fields (the feeds' columns), for lookups and alerts. */
const attackOfEvent = (ev: EventRow) => ({
  malwareFamily: ev.malwareFamily, attackSoftware: ev.attackSoftware, attackTechniques: ev.attackTechniques,
})

function badRequest(result: { success: boolean; error?: z.ZodError }, c: { json: (b: unknown, s: 400) => Response }) {
  if (!result.success) return c.json({ detail: result.error?.issues[0]?.message ?? 'Invalid request body' }, 400)
}

/** The distribution a user may set, or an error message. */
function allowedDistribution(user: User, wanted: string | undefined): { value?: 'organisation' | 'all_tenants' | 'platform'; error?: string } {
  if (wanted === 'platform') return { error: 'Platform events cannot be created here' }
  return { value: (wanted as 'organisation' | 'all_tenants' | undefined) ?? 'organisation' }
}

// ── GET / ─── events this user may see ─────────────────────────
app.get('/', authMiddleware, requireAction('ti_event.view'), async (c) => {
  try {
    const user = c.get('user') as User
    const db = getDb(c.env)
    const status = c.req.query('status')
    // MyCERT's advisories are listed on their own tab (GET /cti/mycert), not among the events
    const conditions = [visibleWhere(user), isNull(tiEvents.origin)]
    if (status === 'draft' || status === 'published') conditions.push(eq(tiEvents.status, status))

    const [rows, setting] = await Promise.all([db
      .select({
        ev: tiEvents,
        tenantName: tenants.name,
        author: users.username,
        attributes: sql<number>`(SELECT count(*) FROM cti_indicators c WHERE c.ti_event_id = ${tiEvents.tiEventId})`,
        cves: sql<number>`(SELECT count(*) FROM cti_indicators c WHERE c.ti_event_id = ${tiEvents.tiEventId} AND c.indicator_type = 'cve')`,
      })
      .from(tiEvents)
      .leftJoin(tenants, eq(tenants.tenantId, tiEvents.tenantId))
      .leftJoin(users, eq(users.userId, tiEvents.createdBy))
      .where(and(...conditions))
      .orderBy(descPg(tiEvents.updatedAt))
      .limit(200), alertSetting(db, user)])

    return c.json({
      items: rows.map(r => eventOut(r.ev, user, {
        tenant_name: r.ev.tenantId ? r.tenantName : null,
        own: !!r.ev.tenantId && r.ev.tenantId === user.tenantId,
        author: r.author, attribute_count: r.attributes, cve_count: r.cves,
        ...alertsHere(r.ev, user.tenantId, setting),
      })),
      // the viewer tenant's default for events other tenants share (null: no tenant)
      shared_event_alerts: user.tenantId ? setting.tenantDefault : null,
      can_set_shared_default: user.role === 'tenant_superadmin',
    })
  } catch (err) {
    console.error('ti events list error:', err)
    return c.json({ detail: 'Failed to fetch threat-intel events' }, 500)
  }
})

// ── POST / ─── create a draft event ────────────────────────────
app.post('/', authMiddleware, requireAction('ti_event.create'), zValidator('json', eventBody, badRequest), async (c) => {
  try {
    const user = c.get('user') as User
    const db = getDb(c.env)
    const body = c.req.valid('json')
    const dist = allowedDistribution(user, body.distribution)
    if (dist.error) return c.json({ detail: dist.error }, 403)
    if (!user.tenantId) return c.json({ detail: 'Your account has no tenant' }, 403)

    const [ev] = await db.insert(tiEvents).values({
      tenantId: user.tenantId,
      title: body.title,
      description: body.description ?? null,
      threatLevel: body.threat_level ?? 'medium',
      distribution: dist.value!,
      tags: body.tags ?? [],
      ...attackFields(body),
      createdBy: user.userId,
    }).returning()
    if (!ev) return c.json({ detail: 'Failed to create event' }, 500)
    await audit(db, user, ev, 'ti_event.create', { title: ev.title, distribution: ev.distribution })
    return c.json(eventOut(ev, user, { attribute_count: 0, cve_count: 0, own: !!ev.tenantId }), 201)
  } catch (err) {
    console.error('ti event create error:', err)
    return c.json({ detail: 'Failed to create event' }, 500)
  }
})

// ── GET /:id ─── one event with its attributes ─────────────────
app.get('/:id', authMiddleware, requireAction('ti_event.view'), async (c) => {
  try {
    const user = c.get('user') as User
    const db = getDb(c.env)
    const ev = await loadEvent(db, c.req.param('id'))
    if (!ev || !canView(user, ev)) return c.json({ detail: 'Event not found' }, 404)
    // Open alerts this event drives now (in the viewer's own tenant; superadmins: all): those linked through one of its
    // indicators, and rule R12's, which name the event in details.ti_event_ids (an installed program an advisory
    // names), and SBOM package alerts carrying it (R12 folded in: details.advisories), the same three the MyCERT list
    // counts (services/mycertAdvisories.ts driven), so the numbers agree.
    const viewerTenant = user.role === 'superadmin' ? sql`true` : sql`a.tenant_id = ${user.tenantId ?? null}`
    const [attrs, matches, setting] = await Promise.all([
      db.select().from(ctiIndicators)
        .where(eq(ctiIndicators.tiEventId, ev.tiEventId))
        .orderBy(ascPg(ctiIndicators.indicatorType), ascPg(ctiIndicators.value))
        .limit(MAX_ATTRIBUTES_PER_EVENT),
      sqlRows<Record<string, unknown>>(db, sql`
        SELECT DISTINCT e.event_id, e.event_type, e.severity, e.details->>'indicator_value' AS indicator_value,
               -- an SBOM package alert: the CVE of this event it holds, and the package
               CASE WHEN c.indicator_type = 'cve' THEN c.value ELSE e.details->>'cve_id' END AS cve_id,
               e.details->>'package_name' AS package_name,
               e.details->>'observed' AS observed, e.details->>'match_kind' AS match_kind, e.details->>'rule' AS rule,
               a.asset_id, COALESCE(a.hostname, a.ip_address) AS asset_name
        FROM event_cti_indicators l
        JOIN cti_indicators c ON c.indicator_id = l.indicator_id AND c.ti_event_id = ${ev.tiEventId}
        JOIN events e ON e.event_id = l.event_id AND e.status IN ('open', 'in_progress')
        JOIN assets a ON a.asset_id = e.asset_id
        WHERE ${viewerTenant}
        UNION
        SELECT e.event_id, e.event_type, e.severity, e.details->>'indicator_value' AS indicator_value,
               NULL AS cve_id, NULL AS package_name,
               e.details->>'observed' AS observed, e.details->>'match_kind' AS match_kind, e.details->>'rule' AS rule,
               a.asset_id, COALESCE(a.hostname, a.ip_address) AS asset_name
        FROM events e
        JOIN assets a ON a.asset_id = e.asset_id
        WHERE e.event_type = 'cti_match' AND e.status IN ('open', 'in_progress') AND e.details->>'rule' = 'R12'
          AND EXISTS (SELECT 1 FROM json_each(e.details, '$.ti_event_ids') j WHERE j.value = ${ev.tiEventId})
          AND ${viewerTenant}
        UNION
        SELECT e.event_id, e.event_type, e.severity, NULL AS indicator_value, NULL AS cve_id,
               e.details->>'package_name' AS package_name, e.details->>'package_version' AS observed,
               NULL AS match_kind, 'advisory' AS rule,
               a.asset_id, COALESCE(a.hostname, a.ip_address) AS asset_name
        FROM events e
        JOIN assets a ON a.asset_id = e.asset_id
        WHERE e.event_type = 'cve_detected' AND e.status IN ('open', 'in_progress')
          AND EXISTS (SELECT 1 FROM json_each(e.details, '$.advisories') j WHERE json_extract(j.value, '$.id') = ${ev.tiEventId})
          AND ${viewerTenant}
        LIMIT 50
      `),
      alertSetting(db, user),
    ])
    const [owner] = ev.tenantId && ev.tenantId !== user.tenantId
      ? await db.select({ name: tenants.name }).from(tenants).where(eq(tenants.tenantId, ev.tenantId)).limit(1)
      : []
    return c.json(eventOut(ev, user, {
      ...alertsHere(ev, user.tenantId, setting),
      shared_event_alerts: user.tenantId ? setting.tenantDefault : null,
      tenant_name: owner?.name ?? null,
      own: !!ev.tenantId && ev.tenantId === user.tenantId,
      attribute_count: attrs.length,
      attributes: attrs.map(attributeOut),
      matching_alerts: matches,
    }))
  } catch (err) {
    console.error('ti event get error:', err)
    return c.json({ detail: 'Failed to fetch event' }, 500)
  }
})

// ── PATCH /:id ─── edit title, description, level, sharing, tags ──
app.patch('/:id', authMiddleware, requireAction('ti_event.edit'), zValidator('json', eventBody.partial(), badRequest), async (c) => {
  try {
    const user = c.get('user') as User
    const db = getDb(c.env)
    const ev = await loadEvent(db, c.req.param('id'))
    if (!ev || !canView(user, ev)) return c.json({ detail: 'Event not found' }, 404)
    if (!canEdit(user, ev)) return c.json({ detail: 'You cannot edit this event' }, 403)
    const body = c.req.valid('json')
    let distribution = ev.distribution
    if (body.distribution !== undefined) {
      const dist = allowedDistribution(user, body.distribution)
      if (dist.error) return c.json({ detail: dist.error }, 403)
      distribution = dist.value!
    }
    const [updated] = await db.update(tiEvents).set({
      ...(body.title !== undefined ? { title: body.title } : {}),
      ...(body.description !== undefined ? { description: body.description ?? null } : {}),
      ...(body.threat_level !== undefined ? { threatLevel: body.threat_level } : {}),
      ...(body.tags !== undefined ? { tags: body.tags } : {}),
      ...attackFields(body),
      distribution,
      updatedAt: new Date(),
    }).where(eq(tiEvents.tiEventId, ev.tiEventId)).returning()
    if (!updated) return c.json({ detail: 'Event not found' }, 404)
    // Attribute rows carry the event's name as their source.
    const attackChanged = body.malware_family !== undefined || body.attack_techniques !== undefined
    if ((body.title !== undefined && body.title !== ev.title) || attackChanged) {
      await db.update(ctiIndicators).set({ source: eventSource(updated.title), ...attackOfEvent(updated) })
        .where(eq(ctiIndicators.tiEventId, ev.tiEventId))
    }
    await audit(db, user, updated, 'ti_event.update', body, { title: ev.title, distribution: ev.distribution })
    // Sharing or the title (shown on alerts) changed on a published event: refresh alerts.
    const changed = updated.status === 'published' && (distribution !== ev.distribution || updated.title !== ev.title)
    const alerts = changed ? await refreshAfter(db, updated, ev.distribution) : NO_ALERTS
    return c.json(eventOut(updated, user, alerts))
  } catch (err) {
    console.error('ti event update error:', err)
    return c.json({ detail: 'Failed to update event' }, 500)
  }
})

// ── DELETE /:id ─── delete an event and its attributes ─────────
app.delete('/:id', authMiddleware, requireAction('ti_event.delete'), async (c) => {
  try {
    const user = c.get('user') as User
    const db = getDb(c.env)
    const ev = await loadEvent(db, c.req.param('id'))
    if (!ev || !canView(user, ev)) return c.json({ detail: 'Event not found' }, 404)
    if (!canEdit(user, ev)) return c.json({ detail: 'You cannot delete this event' }, 403)
    await db.batch([
      db.delete(tiEvents).where(eq(tiEvents.tiEventId, ev.tiEventId)),   // attributes and their alert links cascade
      audit(db, user, ev, 'ti_event.delete', null, { title: ev.title, status: ev.status, distribution: ev.distribution }),
    ])
    const alerts = ev.status === 'published' ? await refreshAfter(db, ev) : NO_ALERTS
    return c.json({ deleted: true, ...alerts })
  } catch (err) {
    console.error('ti event delete error:', err)
    return c.json({ detail: 'Failed to delete event' }, 500)
  }
})

// ── PUT /:id/alerts ─── the viewer tenant's choice for another tenant's shared event ──
// {alerts: true | false} raises alerts from it here, or not, whatever the tenant's default;
// null goes back to the default. Needs ti_event.publish: like publishing an own event, it makes
// indicators raise alerts in the tenant.
app.put('/:id/alerts', authMiddleware, requireAction('ti_event.publish'),
  zValidator('json', z.object({ alerts: z.boolean().nullable() }), badRequest), async (c) => {
  try {
    const user = c.get('user') as User
    const db = getDb(c.env)
    const ev = await loadEvent(db, c.req.param('id'))
    if (!ev || !canView(user, ev)) return c.json({ detail: 'Event not found' }, 404)
    const tenantId = user.tenantId
    if (!tenantId) return c.json({ detail: 'Your account has no tenant' }, 403)
    if (!ev.tenantId || ev.tenantId === tenantId || ev.distribution !== 'all_tenants') {
      return c.json({ detail: 'Only an event another tenant shares with all tenants has this choice' }, 400)
    }
    const { alerts } = c.req.valid('json')
    const [prev] = await db.select({ alerts: tiEventAlertChoices.alerts }).from(tiEventAlertChoices)
      .where(and(eq(tiEventAlertChoices.tenantId, tenantId), eq(tiEventAlertChoices.tiEventId, ev.tiEventId))).limit(1)
    const write = alerts === null
      ? db.delete(tiEventAlertChoices).where(and(eq(tiEventAlertChoices.tenantId, tenantId), eq(tiEventAlertChoices.tiEventId, ev.tiEventId)))
      : db.insert(tiEventAlertChoices).values({ tenantId, tiEventId: ev.tiEventId, alerts, setBy: user.userId })
          .onConflictDoUpdate({ target: [tiEventAlertChoices.tenantId, tiEventAlertChoices.tiEventId], set: { alerts, setBy: user.userId, setAt: new Date() } })
    await db.batch([
      write,
      db.insert(auditLogs).values({
        userId: user.userId, tenantId, actionType: 'ti_event.alert_choice', targetEntity: ev.tiEventId,
        previousState: { alerts: prev?.alerts ?? null }, newState: { alerts, title: ev.title },
      }),
    ])
    const changed = alertsOut(await refreshIntelAlerts(db, { tenantId }))
    return c.json(eventOut(ev, user, { ...alertsHere(ev, tenantId, await alertSetting(db, user)), ...changed }))
  } catch (err) {
    console.error('ti event alert choice error:', err)
    return c.json({ detail: 'Failed to save the choice' }, 500)
  }
})

// ── POST /:id/publish · /:id/unpublish ────────────────────────
async function setStatus(c: Context<{ Bindings: Env }>, status: 'draft' | 'published') {
  const user = c.get('user') as User
  const db = getDb(c.env)
  const ev = await loadEvent(db, c.req.param('id') ?? '')
  if (!ev || !canView(user, ev)) return c.json({ detail: 'Event not found' }, 404)
  if (!canEdit(user, ev)) return c.json({ detail: 'You cannot change this event' }, 403)
  if (ev.status === status) return c.json(eventOut(ev, user, NO_ALERTS))
  const now = new Date()
  const [updated] = await db.update(tiEvents)
    .set({ status, updatedAt: now, ...(status === 'published' ? { publishedAt: now } : {}) })
    .where(eq(tiEvents.tiEventId, ev.tiEventId)).returning()
  if (!updated) return c.json({ detail: 'Event not found' }, 404)
  await audit(db, user, updated, status === 'published' ? 'ti_event.publish' : 'ti_event.unpublish', { status }, { status: ev.status })
  return c.json(eventOut(updated, user, await refreshAfter(db, updated)))
}

app.post('/:id/publish', authMiddleware, requireAction('ti_event.publish'), async (c) => {
  try { return await setStatus(c, 'published') } catch (err) {
    console.error('ti event publish error:', err)
    return c.json({ detail: 'Failed to publish event' }, 500)
  }
})

app.post('/:id/unpublish', authMiddleware, requireAction('ti_event.publish'), async (c) => {
  try { return await setStatus(c, 'draft') } catch (err) {
    console.error('ti event unpublish error:', err)
    return c.json({ detail: 'Failed to unpublish event' }, 500)
  }
})

// ── POST /:id/attributes ─── paste values (one per line) ──────
const eventSource = (title: string) => `Event: ${title}`.slice(0, 100)

const addBody = z.object({
  text: z.string().min(1).max(500_000),
  type: z.enum(IOC_TYPES).optional(),          // forces one type for every value
  to_ids: z.boolean().optional(),
  comment: z.string().max(1000).nullish(),
})

app.post('/:id/attributes', authMiddleware, requireAction('ti_event.edit'), zValidator('json', addBody, badRequest), async (c) => {
  try {
    const user = c.get('user') as User
    const db = getDb(c.env)
    const ev = await loadEvent(db, c.req.param('id'))
    if (!ev || !canView(user, ev)) return c.json({ detail: 'Event not found' }, 404)
    if (!canEdit(user, ev)) return c.json({ detail: 'You cannot change this event' }, 403)
    const body = c.req.valid('json')
    const { parsed, rejected } = parseIocs(body.text, body.type as IocType | undefined)
    if (parsed.length > MAX_ATTRIBUTES_PER_ADD) {
      return c.json({ detail: `At most ${MAX_ATTRIBUTES_PER_ADD} values at a time (got ${parsed.length})` }, 400)
    }
    const attributeCount = async () => (await db.select({ n: sql<number>`count(*)` })
      .from(ctiIndicators).where(eq(ctiIndicators.tiEventId, ev.tiEventId)))[0]?.n ?? 0
    const existing = await attributeCount()
    if (existing + parsed.length > MAX_ATTRIBUTES_PER_EVENT) {
      return c.json({ detail: `An event holds at most ${MAX_ATTRIBUTES_PER_EVENT} attributes` }, 400)
    }

    const now = new Date()
    const rows = parsed.map(p => {
      const warning = warninglistOf(p.type, p.value)
      return {
        source: eventSource(ev.title),
        indicatorType: p.type,
        value: p.value,
        tenantId: ev.tenantId,
        tiEventId: ev.tiEventId,
        toIds: body.to_ids ?? true,
        comment: body.comment ?? null,
        warning,
        ...attackOfEvent(ev),
        firstSeen: now,
        lastSeen: now,
      }
    })
    let added = 0
    if (rows.length) {
      // One db.batch. The values travel as JSON, 500 to a statement (a multi-row VALUES would be 7 rows to one); values already
      // in the event are skipped, so how many were added is the event's count before and after.
      const attack = attackOfEvent(ev)
      const source = eventSource(ev.title)
      const stmts: unknown[] = jsonChunks(rows.map(r => ({ type: r.indicatorType, value: r.value, warning: r.warning }))).map(chunk => rawStatement(db, sql`
        INSERT INTO cti_indicators (source, indicator_type, value, tenant_id, ti_event_id, to_ids, comment, warning,
                                    malware_family, attack_software, attack_techniques, first_seen, last_seen)
        SELECT ${source}, ${jx('type')}, ${jx('value')}, ${ev.tenantId}, ${ev.tiEventId}, ${body.to_ids ?? true}, ${body.comment ?? null}, ${jx('warning')},
               ${attack.malwareFamily}, ${attack.attackSoftware}, ${attack.attackTechniques ? JSON.stringify(attack.attackTechniques) : null},
               ${now.toISOString()}, ${now.toISOString()}
        FROM json_each(${chunk}) j WHERE true
        ON CONFLICT (ti_event_id, value) WHERE ti_event_id IS NOT NULL DO NOTHING`))
      await db.batch(stmts as unknown as Parameters<typeof db.batch>[0])
      added = (await attributeCount()) - existing
      await db.batch([
        db.update(tiEvents).set({ updatedAt: now }).where(eq(tiEvents.tiEventId, ev.tiEventId)),
        audit(db, user, ev, 'ti_event.attributes_add', { added, rejected: rejected.length }),
      ])
    }
    const touchesAlerts = ev.status === 'published' && added > 0
    const alerts = touchesAlerts ? await refreshAfter(db, ev) : NO_ALERTS
    return c.json({
      added,
      already_present: rows.length - added,
      on_warninglist: rows.filter(r => r.warning).length,
      rejected: rejected.slice(0, 50),
      rejected_count: rejected.length,
      ...alerts,
    }, 201)
  } catch (err) {
    console.error('ti event add attributes error:', err)
    return c.json({ detail: 'Failed to add attributes' }, 500)
  }
})

// ── PATCH /:id/attributes/:attrId ─── to_ids, comment ─────────
const attrPatch = z.object({ to_ids: z.boolean().optional(), comment: z.string().max(1000).nullish() })

app.patch('/:id/attributes/:attrId', authMiddleware, requireAction('ti_event.edit'), zValidator('json', attrPatch, badRequest), async (c) => {
  try {
    const user = c.get('user') as User
    const db = getDb(c.env)
    const ev = await loadEvent(db, c.req.param('id'))
    if (!ev || !canView(user, ev)) return c.json({ detail: 'Event not found' }, 404)
    if (!canEdit(user, ev)) return c.json({ detail: 'You cannot change this event' }, 403)
    const body = c.req.valid('json')
    const [attr] = await db.update(ctiIndicators).set({
      ...(body.to_ids !== undefined ? { toIds: body.to_ids } : {}),
      ...(body.comment !== undefined ? { comment: body.comment ?? null } : {}),
    }).where(and(eq(ctiIndicators.indicatorId, c.req.param('attrId')), eq(ctiIndicators.tiEventId, ev.tiEventId))).returning()
    if (!attr) return c.json({ detail: 'Attribute not found' }, 404)
    const alerts = ev.status === 'published' && body.to_ids !== undefined ? await refreshAfter(db, ev) : NO_ALERTS
    return c.json({ ...attributeOut(attr), ...alerts })
  } catch (err) {
    console.error('ti event update attribute error:', err)
    return c.json({ detail: 'Failed to update attribute' }, 500)
  }
})

// ── DELETE /:id/attributes/:attrId ───────────────────────────
app.delete('/:id/attributes/:attrId', authMiddleware, requireAction('ti_event.edit'), async (c) => {
  try {
    const user = c.get('user') as User
    const db = getDb(c.env)
    const ev = await loadEvent(db, c.req.param('id'))
    if (!ev || !canView(user, ev)) return c.json({ detail: 'Event not found' }, 404)
    if (!canEdit(user, ev)) return c.json({ detail: 'You cannot change this event' }, 403)
    const [attr] = await db.delete(ctiIndicators)
      .where(and(eq(ctiIndicators.indicatorId, c.req.param('attrId')), eq(ctiIndicators.tiEventId, ev.tiEventId)))
      .returning()
    if (!attr) return c.json({ detail: 'Attribute not found' }, 404)
    await audit(db, user, ev, 'ti_event.attribute_delete', null, { type: attr.indicatorType, value: attr.value })
    const alerts = ev.status === 'published' ? await refreshAfter(db, ev) : NO_ALERTS
    return c.json({ deleted: true, ...alerts })
  } catch (err) {
    console.error('ti event delete attribute error:', err)
    return c.json({ detail: 'Failed to delete attribute' }, 500)
  }
})

export default app
