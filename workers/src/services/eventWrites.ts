// Set-based writes of alerts (events), for the services that raise, refresh, reopen and close many at a time
// (package alerts, exposure, service CVEs, drift). Every statement of a db.batch counts toward D1's 1000 queries per Worker
// invocation, so a change that used to be one statement per alert is one statement per few hundred alerts: the rows travel as
// one JSON parameter (d1Sql jsonChunks) and are read with json_each. The events AFTER triggers (reopen counting, the knowledge
// graph outbox) still fire for every row: INSERT ... SELECT and UPDATE ... FROM are ordinary row writes.
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NEW_ID, inJson, jsonChunks, jx, rawStatement } from '../db/d1Sql'
import { events } from '../db/schema.d1'

type Statement = ReturnType<typeof rawStatement>

export interface NewEvent {
  /** given when something else points at it (the drift history); else one is generated */
  eventId?: string
  assetId: string; eventType: typeof events.$inferInsert['eventType']; severity: string
  details: unknown; firstSeen: Date; lastSeen: Date
}

/** New alerts: one INSERT ... SELECT per chunk. */
export function insertEvents(db: DB, list: NewEvent[]): Statement[] {
  const rows = list.map((e) => ({
    eventId: e.eventId ?? null, assetId: e.assetId, eventType: e.eventType, severity: e.severity,
    details: JSON.stringify(e.details), firstSeen: e.firstSeen.toISOString(), lastSeen: e.lastSeen.toISOString(),
  }))
  return jsonChunks(rows).map((chunk) => rawStatement(db, sql`
    INSERT INTO events (event_id, asset_id, event_type, severity, details, first_seen, last_seen)
    SELECT COALESCE(${jx('eventId')}, ${NEW_ID}), ${jx('assetId')}, ${jx('eventType')}, ${jx('severity')}, ${jx('details')}, ${jx('firstSeen')}, ${jx('lastSeen')}
    FROM json_each(${chunk}) j`))
}

export interface EventRefresh {
  eventId: string; severity: string; details: unknown
  /** a new last_seen; omitted keeps it */
  lastSeen?: Date
  /** one more occurrence */
  bump?: boolean
  /** back to open, with this resolution note (null clears it) */
  reopen?: { note: string | null }
}

/** Alerts seen again: severity and details always, last_seen and occurrences when asked, status back to open when reopened.
 *  One UPDATE ... FROM per chunk. `onlyStatuses`: an alert in another status by the time the statement runs is left as it is. */
export function refreshEvents(db: DB, list: EventRefresh[], updatedAt: Date, onlyStatuses?: readonly string[]): Statement[] {
  const stamp = updatedAt.toISOString()
  const rows = list.map((r) => ({
    eventId: r.eventId, severity: r.severity, details: JSON.stringify(r.details), lastSeen: r.lastSeen ? r.lastSeen.toISOString() : null,
    bump: r.bump ? 1 : 0, reopen: r.reopen ? 1 : 0, note: r.reopen?.note ?? null,
  }))
  return jsonChunks(rows).map((chunk) => rawStatement(db, sql`
    WITH j AS MATERIALIZED (SELECT ${jx('eventId')} AS id, ${jx('severity')} AS severity, ${jx('details')} AS details, ${jx('lastSeen')} AS last_seen,
                 ${jx('bump')} AS bump, ${jx('reopen')} AS reopen, ${jx('note')} AS note FROM json_each(${chunk}) j)
    UPDATE events SET severity = j.severity, details = j.details,
      last_seen = COALESCE(j.last_seen, events.last_seen), occurrences = events.occurrences + j.bump, updated_at = ${stamp},
      status = CASE WHEN j.reopen = 1 THEN 'open' ELSE events.status END,
      resolved_at = CASE WHEN j.reopen = 1 THEN NULL ELSE events.resolved_at END,
      resolved_by = CASE WHEN j.reopen = 1 THEN NULL ELSE events.resolved_by END,
      resolution_note = CASE WHEN j.reopen = 1 THEN j.note ELSE events.resolution_note END
    FROM j
    WHERE events.event_id = j.id${onlyStatuses ? sql` AND ${inJson(events.status, onlyStatuses)}` : sql``}`))
}

/** Alerts closed as resolved with one note. The ids travel as one parameter each chunk of 2,000. `onlyStatuses`: an alert that
 *  is in another status by the time the statement runs (a person closed it meanwhile) is left as it is. */
export function resolveEvents(db: DB, ids: string[], note: string, now: Date, onlyStatuses?: readonly string[]): Statement[] {
  const out: Statement[] = []
  for (let i = 0; i < ids.length; i += 2000) {
    out.push(rawStatement(db, sql`
      UPDATE events SET status = 'resolved', resolved_at = ${now.toISOString()}, updated_at = ${now.toISOString()}, resolution_note = ${note}
      WHERE ${inJson(events.eventId, ids.slice(i, i + 2000))}${onlyStatuses ? sql` AND ${inJson(events.status, onlyStatuses)}` : sql``}`))
  }
  return out
}

/** Alerts closed as resolved with a note of their own each (rows {id, note}): one UPDATE ... FROM per chunk, however many
 *  distinct notes there are. Same columns as resolveEvents. */
export function resolveEventsWithNotes(db: DB, list: { id: string; note: string }[], now: Date): Statement[] {
  const stamp = now.toISOString()
  return jsonChunks(list).map((chunk) => rawStatement(db, sql`
    WITH v AS MATERIALIZED (SELECT ${jx('id')} AS id, ${jx('note')} AS note FROM json_each(${chunk}) j)
    UPDATE events SET status = 'resolved', resolved_at = ${stamp}, updated_at = ${stamp}, resolution_note = v.note
    FROM v
    WHERE events.event_id = v.id`))
}

/** Runs statements in db.batch chunks. */
export async function runStatements(db: DB, stmts: unknown[], size = 100): Promise<void> {
  for (let i = 0; i < stmts.length; i += size) {
    const part = stmts.slice(i, i + size)
    if (part.length) await db.batch(part as [unknown, ...unknown[]] as Parameters<typeof db.batch>[0])
  }
}
