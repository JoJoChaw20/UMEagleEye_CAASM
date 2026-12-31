// Threat sightings (rule R7, lib/sightings.ts): the host agent's side.
//
//   GET  /sightings/indicators?part=feeds&after=<cursor>&limit=2000
//        the tenant's matchable feed domains, IPs and malware file hashes, paged by (last_seen, indicator_id); the
//        agent keeps the last `next` and asks again for what changed since (a weekly full
//        resync starts without a cursor and replaces its list, dropping removed entries)
//   GET  /sightings/indicators?part=events
//        the domains and IPs of the published threat-intel events its tenant may match, whole
//        (small; fetched more often, so an analyst's new event reaches the agents quickly)
//   POST /sightings  {hits: [...]}
//        what this computer looked up, connected to or runs (a program's file hash) that is on the list; re-checked here,
//        then one cti_match alert per (asset, listed value), match_kind 'sighting'
//
// Agent auth: X-Agent-ID + Bearer key (as routes/network.ts). Matching happens on the
// computer; lookups and connections that match nothing never leave it.

import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator'
import { z } from 'zod'
import { and, eq, sql, type SQL } from 'drizzle-orm'
import type { Env } from '../types'
import { getDb } from '../db/client'
import { jsonChunks, jsonList, jx, rawStatement, rows } from '../db/d1Sql'
import { agents, events } from '../db/schema.d1'
import { FEED_FRESH, matchableSql, sharedBySql } from '../services/threatIntel'
import { urlHostAfterUserSql } from '../services/ctiSql'
import { insertEvents, refreshEvents, runStatements } from '../services/eventWrites'
import { hubOf } from '../services/agentHub'
import { TENANT_SUSPENDED, isTenantSuspended } from '../services/tenantStatus'
import {
  LIST_PAGE, LIST_RULES, cleanHits, cursorIso, decodeCursor, encodeCursor, listItems, lookupValues, matchHits, planSightings,
  type ExistingSighting, type IndicatorRow,
} from '../lib/sightings'

const app = new Hono<{ Bindings: Env }>()
type Db = ReturnType<typeof getDb>

// Event indicators sent whole; beyond this the agent gets the first ones and `truncated`.
const MAX_EVENT_VALUES = 20_000

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input))
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('')
}

function sameHash(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

async function authenticateAgent(c: { req: { header(name: string): string | undefined } }, db: Db) {
  const auth = c.req.header('Authorization')
  const agentId = c.req.header('X-Agent-ID')
  if (!auth?.startsWith('Bearer ') || !agentId || !z.string().uuid().safeParse(agentId).success) return null
  const [agent] = await db.select().from(agents).where(eq(agents.agentId, agentId)).limit(1)
  return agent && !agent.retiredAt && sameHash(await sha256Hex(auth.slice(7)), agent.apiKeyHash) ? agent : null
}

// One parameter whatever the length (D1 allows 100 per statement); an empty list matches nothing
const inList = (column: SQL, values: string[]): SQL =>
  values.length ? sql`${column} IN ${jsonList(values)}` : sql`false`

// The host of a URL indicator, as lib/sightings.ts listItem reads it; only an IPv4 host counts.
const URL_HOST = urlHostAfterUserSql(sql`c.value`)

app.get('/indicators', async (c) => {
  const events = c.req.query('part') === 'events'
  // The event list, asked every 30 minutes by each computer, comes from the AgentHub while no one has
  // edited threat events (docs/plans/2026-11-23-quiet-database.md); the database is asked otherwise.
  const hub = events ? hubOf(c.env) : null
  const auth = c.req.header('Authorization')
  const agentId = c.req.header('X-Agent-ID')
  if (hub && auth?.startsWith('Bearer ') && agentId && z.string().uuid().safeParse(agentId).success) {
    try {
      const cached = await hub.eventsFor(agentId, await sha256Hex(auth.slice(7)))
      if (cached) return c.json(cached as Record<string, unknown>)
    } catch (err) {
      console.error('sightings: agent hub failed:', err)
    }
  }

  const db = getDb(c.env)
  const agent = await authenticateAgent(c, db)
  if (!agent) return c.json({ detail: 'Invalid credentials' }, 401)
  if (agent.kind !== 'host' || !agent.tenantId) return c.json({ detail: 'Sightings are for a computer\'s own agent' }, 403)
  // its organisation suspended (services/tenantStatus.ts; middleware/agentTenantGate.ts leaves this route to here)
  if (await isTenantSuspended(db, agent.tenantId)) return c.json({ detail: TENANT_SUSPENDED }, 403)
  const tenant = sql`${agent.tenantId}`

  if (events) {
    const listed = await rows<{ type: string; value: string }>(db, sql`
      SELECT c.indicator_type AS type, c.value
      FROM cti_indicators c JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE c.indicator_type IN ('ip', 'domain', 'url', 'hash') AND ${matchableSql(tenant)}
      ORDER BY c.indicator_id
      LIMIT ${MAX_EVENT_VALUES + 1}
    `)
    const body = { items: listItems(listed.slice(0, MAX_EVENT_VALUES)), truncated: listed.length > MAX_EVENT_VALUES, rules: LIST_RULES }
    if (hub) await hub.rememberEvents(agent.tenantId, body).catch((err: unknown) => console.error('sightings: agent hub failed:', err))
    return c.json(body)
  }

  const rawAfter = c.req.query('after')
  const after = decodeCursor(rawAfter)
  if (rawAfter && !after) return c.json({ detail: 'Invalid cursor' }, 400)
  const limit = Math.min(Math.max(Number(c.req.query('limit')) || LIST_PAGE, 100), LIST_PAGE)
  // Feed entries only (ti_event_id NULL): matchable when to_ids, not on a warninglist, and still
  // listed by a feed recently (services/threatIntel.ts FEED_FRESH).
  const afterSeen = after ? cursorIso(after.seen) : null
  if (rawAfter && !afterSeen) return c.json({ detail: 'Invalid cursor' }, 400)
  const page = await rows<{ type: string; value: string; seen: string; id: string }>(db, sql`
    SELECT c.indicator_type AS type, c.value, c.last_seen AS seen, c.indicator_id AS id
    FROM cti_indicators c
    WHERE c.ti_event_id IS NULL AND c.to_ids AND c.warning IS NULL AND c.indicator_type IN ('ip', 'domain', 'url', 'hash') AND ${FEED_FRESH}
      ${after ? sql`AND (c.last_seen, c.indicator_id) > (${afterSeen}, ${after.id})` : sql``}
    ORDER BY c.last_seen, c.indicator_id
    LIMIT ${limit}
  `)
  const last = page[page.length - 1]
  return c.json({
    items: listItems(page),
    next: last ? encodeCursor(last.seen, last.id) : (rawAfter ?? null),
    done: page.length < limit,
    rules: LIST_RULES,
  })
})

app.post('/', zValidator('json', z.object({ hits: z.array(z.unknown()).max(1000) })), async (c) => {
  const db = getDb(c.env)
  const agent = await authenticateAgent(c, db)
  if (!agent) return c.json({ detail: 'Invalid credentials' }, 401)
  if (agent.kind !== 'host' || !agent.tenantId) return c.json({ detail: 'Sightings are for a computer\'s own agent' }, 403)
  const assetId = agent.hostAssetId
  if (!assetId) return c.json({ detail: 'This agent has not sent its inventory yet, so its computer is not known' }, 409)

  const now = new Date()
  const { hits, rejected } = cleanHits(c.req.valid('json').hits, now)
  if (hits.length === 0) return c.json({ accepted: 0, dropped: 0, rejected, created: 0, updated: 0, reopened: 0 })

  // The re-check: only what the tenant's matchable indicators list now counts.
  const { ips, names, hashes } = lookupValues(hits)
  const indicators = await rows<IndicatorRow>(db, sql`
    SELECT c.indicator_id AS "indicatorId", c.indicator_type AS type, c.value, c.source,
           c.ti_event_id AS "tiEventId", te.title, te.threat_level AS level,
           c.confidence_score AS confidence, ${sharedBySql(sql`${agent.tenantId}`)} AS "sharedBy"
    FROM cti_indicators c LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
    WHERE ${matchableSql(sql`${agent.tenantId}`)} AND (
      (c.indicator_type = 'ip' AND ${inList(sql`c.value`, ips)})
      OR (c.indicator_type = 'domain' AND ${inList(sql`c.value`, names)})
      OR (c.indicator_type = 'url' AND ${inList(URL_HOST, ips)})
      -- hashes are stored as the feed wrote them (a few in upper case): both spellings, so the index serves it
      OR (c.indicator_type = 'hash' AND ${inList(sql`c.value`, [...hashes, ...hashes.map(h => h.toUpperCase())])})
    )
    LIMIT 1000
  `)
  const { matched, dropped } = matchHits(hits, indicators)
  if (matched.length === 0) {
    return c.json({ accepted: 0, dropped: dropped.length, rejected, created: 0, updated: 0, reopened: 0 })
  }

  const existingRows = await db.select({
    eventId: events.eventId, status: events.status, resolvedAt: events.resolvedAt, details: events.details,
  }).from(events).where(and(
    eq(events.assetId, assetId), eq(events.eventType, 'cti_match'),
    sql`${events.details}->>'match_kind' = 'sighting'`,
    inList(sql`${events.details}->>'indicator_value'`, matched.map(m => m.listed)),
  ))
  const plan = planSightings({
    matched, existing: existingRows as unknown as ExistingSighting[], newId: () => crypto.randomUUID(),
  })

  // Set-based: a computer's matched values are one INSERT ... SELECT, one UPDATE ... FROM and a few more statements
  // (services/eventWrites.ts), each carrying its rows as one JSON parameter, so an upload costs a handful of queries.
  const reopenNote = 'Reopened: this computer contacted the listed domain or IP again'
  const updates = plan.update
  const statements: unknown[] = [
    ...insertEvents(db, plan.insert.map(w => ({
      eventId: w.eventId, assetId, eventType: 'cti_match' as const, severity: w.severity, details: w.details,
      firstSeen: w.firstSeen, lastSeen: w.lastSeen,
    }))),
    ...refreshEvents(db, updates.map(u => ({
      eventId: u.eventId, severity: u.severity, details: u.details, lastSeen: u.lastSeen,
      bump: u.reopen, ...(u.reopen ? { reopen: { note: reopenNote } } : {}),
    })), now),
    ...jsonChunks(updates.filter(u => u.reopen).map(u => ({ eventId: u.eventId, prev: u.prevStatus }))).map(chunk => rawStatement(db, sql`
      INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
      SELECT NULL, ${agent.tenantId}, 'alert_auto', ${jx('eventId')}, json_object('status', ${jx('prev')}),
             json_object('status', 'open', 'note', 'this computer contacted the listed domain or IP again')
      FROM json_each(${chunk}) j`)),
    ...jsonChunks([...plan.insert, ...plan.update].flatMap(w => w.indicatorIds.map(indicatorId => ({ eventId: w.eventId, indicatorId })))).map(chunk => rawStatement(db, sql`
      INSERT INTO event_cti_indicators (event_id, indicator_id)
      SELECT ${jx('eventId')}, ${jx('indicatorId')} FROM json_each(${chunk}) j WHERE true
      ON CONFLICT DO NOTHING`)),
  ]
  await runStatements(db, statements)

  return c.json({
    accepted: hits.length - dropped.length, dropped: dropped.length, rejected,
    created: plan.insert.length, updated: plan.update.length, reopened: plan.update.filter(u => u.reopen).length,
  })
})

export default app
