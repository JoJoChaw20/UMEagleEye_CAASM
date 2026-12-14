// The database side of the organisation's public addresses (lib/publicAddress.ts, D4): recording them,
// listing them, and the blocklist check (rule R11). Spamhaus DROP (criminal network ranges) was part of it
// until 28 Nov 2026: it never matched a real address, and the user keeps the sources few (MyCERT, CISA KEV,
// ThreatFox); an address is still checked against ThreatFox's IPs and URL hosts and the published events.
import { and, eq, sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { inJson, isoShift, jsonMerge, rows } from '../db/d1Sql'
import { auditLogs, events, publicAddresses } from '../db/schema.d1'
import { matchableSql } from './threatIntel'
import {
  listKindOf, planR11, r11Details, r11Severity, isPublicAddressStatus,
  type Listing, type R11Have, type R11Want,
} from '../lib/publicAddress'

export type AddressScope = { tenantId: string } | { all: true }

export interface AddressWithAsset {
  public_address_id: string; tenant_id: string; ip: string; status: string; blocklists: unknown; asset_id: string | null
}

/** The addresses matching `where` (on alias p), each with the asset its alerts go on: the network's
 *  gateway when the agent that last reported the address named one and it is in the inventory, else
 *  that agent's own computer, else an asset holding the address itself; null when none. */
export async function addressesWithAsset(db: DB, where: SQL): Promise<AddressWithAsset[]> {
  // the /24 of the gateway: '192.168.1.1' -> '192.168.1.0/24' (a value that does not end in .digits stays as it is, as the regexp did)
  const gw = sql`la.config->>'default_gateway'`
  const head = sql`rtrim(${gw}, '0123456789')`
  const net = sql`(CASE WHEN substr(${head}, -1) = '.' AND ${head} <> ${gw} THEN ${head} || '0' ELSE ${gw} END) || '/24'`
  return rows<AddressWithAsset>(db, sql`
    SELECT p.public_address_id, p.tenant_id, p.ip, p.status, p.blocklists,
      COALESCE(
        (SELECT g.asset_id FROM (
           SELECT ad.asset_id, (ad.network_key = ${net}) AS on_net FROM asset_addresses ad JOIN assets s ON s.asset_id = ad.asset_id
           WHERE s.tenant_id = p.tenant_id AND ad.ended_at IS NULL AND ad.ip_address = ${gw}) g
          ORDER BY g.on_net DESC NULLS FIRST
          LIMIT 1),
        la.host_asset_id,
        (SELECT s.asset_id FROM assets s WHERE s.tenant_id = p.tenant_id AND s.ip_address = p.ip LIMIT 1)
      ) AS asset_id
    FROM public_addresses p
    LEFT JOIN agents la ON la.agent_id = p.last_agent_id AND la.tenant_id = p.tenant_id
    WHERE ${where}`, { blocklists: 'json' })
}

export interface CheckResult { addresses: number; listed: number; created: number; updated: number; reopened: number; resolved: number }

/**
 * R11: the tenant's public addresses against the blocklists (the feeds' IPs and URL hosts the tenant may
 * match, and published events, MyCERT's included). Stores what each list says on the address, then raises,
 * updates, reopens or resolves one threat-intel alert per (asset, address): on the network's gateway when
 * an agent reported it and it is in the inventory, else on the agent's own computer, else on an asset
 * with that address. An address with none of these is listed on the Network page only.
 */
export async function checkPublicAddresses(db: DB, scope: AddressScope): Promise<CheckResult> {
  const out: CheckResult = { addresses: 0, listed: 0, created: 0, updated: 0, reopened: 0, resolved: 0 }
  const where: SQL = 'tenantId' in scope ? sql`p.tenant_id = ${scope.tenantId}` : sql`true`
  const addrs = await addressesWithAsset(db, where)
  out.addresses = addrs.length

  const listings = new Map<string, Listing[]>(addrs.map((a) => [a.public_address_id, []]))
  if (addrs.length) {
    const visible = matchableSql(sql.raw('p.tenant_id'))
    // A URL indicator counts for the address its host is (a bare IPv4 between '://' and the first of : / ? #, after a
    // scheme of letters, digits and + . -): the regexp the Postgres query used, written with instr/GLOB.
    const urlHost = sql`(SELECT w.*, substr(w.rest, 1, min(
        CASE WHEN instr(w.rest, ':') = 0 THEN length(w.rest) + 1 ELSE instr(w.rest, ':') END,
        CASE WHEN instr(w.rest, '/') = 0 THEN length(w.rest) + 1 ELSE instr(w.rest, '/') END,
        CASE WHEN instr(w.rest, '?') = 0 THEN length(w.rest) + 1 ELSE instr(w.rest, '?') END,
        CASE WHEN instr(w.rest, '#') = 0 THEN length(w.rest) + 1 ELSE instr(w.rest, '#') END) - 1) AS host
      FROM (SELECT u.*, substr(u.value, 1, instr(u.value, '://') - 1) AS scheme, substr(u.value, instr(u.value, '://') + 3) AS rest
            FROM cti_indicators u WHERE u.indicator_type = 'url' AND instr(u.value, '://') > 1) w
      WHERE w.scheme GLOB '[A-Za-z]*' AND w.scheme NOT GLOB '*[^A-Za-z0-9+.-]*')`
    const hits = await rows<{ public_address_id: string; source: string; itype: string; value: string; conf: number | null; family: string | null; ti_event_id: string | null; title: string | null }>(db, sql`
      SELECT p.public_address_id, c.source, c.indicator_type AS itype, c.value,
             c.confidence_score AS conf, c.malware_family AS family, c.ti_event_id, te.title
      FROM public_addresses p
      JOIN cti_indicators c ON c.indicator_type = 'ip' AND c.value = p.ip
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE ${where} AND ${visible}
      UNION ALL
      SELECT p.public_address_id, c.source, c.indicator_type, c.value,
             c.confidence_score, c.malware_family, c.ti_event_id, te.title
      FROM public_addresses p
      JOIN ${urlHost} c ON c.host <> '' AND c.host NOT GLOB '*[^0-9.]*' AND c.host = p.ip
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE ${where} AND ${visible}
      LIMIT 5000`)
    for (const h of hits) {
      const fromEvent = !!h.ti_event_id
      listings.get(h.public_address_id)?.push({
        kind: listKindOf(h.source, h.itype, h.conf, fromEvent), source: fromEvent ? (h.title ?? 'Threat-intel event') : h.source,
        value: h.value.slice(0, 300), confidence: h.conf, family: h.family, ref: h.ti_event_id,
      })
    }
  }

  // What each list says now, on the address (the Network page): the values travel as json, a few hundred
  // addresses (and under 60 KB) per statement
  const now = new Date()
  const stamp = now.toISOString()
  let part: { id: string; b: { listings: Listing[] | undefined } }[] = []
  let size = 0
  const flush = async () => {
    if (!part.length) return
    await db.run(sql`
      WITH v AS MATERIALIZED (SELECT value FROM json_each(${JSON.stringify(part)}))
      UPDATE public_addresses AS p SET blocklists = json_extract(v.value, '$.b'), checked_at = ${stamp}
      FROM v WHERE p.public_address_id = json_extract(v.value, '$.id')`)
    part = []; size = 0
  }
  for (const a of addrs) {
    const item = { id: a.public_address_id, b: { listings: listings.get(a.public_address_id) } }
    const len = JSON.stringify(item).length
    if (part.length >= 200 || (part.length && size + len > 60_000)) await flush()
    part.push(item); size += len
  }
  await flush()
  out.listed = addrs.filter((a) => listings.get(a.public_address_id)!.length > 0).length

  // The alerts
  const want: R11Want[] = []
  for (const a of addrs) {
    const status = isPublicAddressStatus(a.status) ? a.status : 'unconfirmed'
    const list = listings.get(a.public_address_id)!
    const severity = r11Severity(status, list)
    if (!severity || !a.asset_id) continue
    want.push({ assetId: a.asset_id, ip: a.ip, severity, details: r11Details(a.ip, a.public_address_id, status, list) })
  }
  const haveRows = await rows<{ event_id: string; asset_id: string; tenant_id: string; status: string; severity: string; details: Record<string, unknown> }>(db, sql`
    SELECT e.event_id, e.asset_id, a.tenant_id, e.status AS status, e.severity AS severity, e.details
    FROM events e JOIN assets a ON a.asset_id = e.asset_id
    WHERE e.event_type = 'cti_match' AND e.details->>'match_kind' = 'public_address'
      AND ${'tenantId' in scope ? sql`a.tenant_id = ${scope.tenantId}` : sql`true`}
    ORDER BY (e.status IN ('open', 'in_progress')) DESC, e.last_seen DESC NULLS FIRST`, { details: 'json' })
  const have: R11Have[] = haveRows.map((r) => ({
    eventId: r.event_id, assetId: r.asset_id, ip: String(r.details?.indicator_value ?? ''), status: r.status,
    severity: r.severity, details: r.details ?? {},
  }))
  const tenantOfEvent = new Map(haveRows.map((r) => [r.event_id, r.tenant_id]))
  const statusOfEvent = new Map(haveRows.map((r) => [r.event_id, r.status]))
  const plan = planR11(want, have)

  const stmts: unknown[] = []
  for (const w of plan.create) {
    stmts.push(db.insert(events).values({ assetId: w.assetId, eventType: 'cti_match', severity: w.severity, details: w.details, firstSeen: now, lastSeen: now }))
  }
  for (const u of plan.update) {
    stmts.push(db.update(events).set({
      severity: u.want.severity, details: jsonMerge(events.details, u.want.details), lastSeen: now, updatedAt: now,
      ...(u.reopen ? {
        status: 'open' as const, resolvedAt: null, resolvedBy: null,
        resolutionNote: 'Reopened: the address is on a blocklist again', occurrences: sql`${events.occurrences} + 1`,
      } : {}),
    }).where(eq(events.eventId, u.eventId)))
    if (u.reopen) {
      stmts.push(db.insert(auditLogs).values({ userId: null, tenantId: tenantOfEvent.get(u.eventId) ?? null, actionType: 'alert_auto',
        targetEntity: u.eventId, previousState: { status: 'resolved' }, newState: { status: 'open', note: 'the address is on a blocklist again' } }))
    }
  }
  if (plan.resolve.length) {
    stmts.push(db.update(events).set({ status: 'resolved', resolvedAt: now, updatedAt: now,
      resolutionNote: 'Auto-resolved: the address is no longer listed, was marked not ours, or was removed' })
      .where(and(inJson(events.eventId, plan.resolve), inJson(events.status, ['open', 'in_progress']))))
    for (const id of plan.resolve) {
      stmts.push(db.insert(auditLogs).values({ userId: null, tenantId: tenantOfEvent.get(id) ?? null, actionType: 'alert_auto',
        targetEntity: id, previousState: { status: statusOfEvent.get(id) ?? 'open' }, newState: { status: 'resolved', note: 'the address is no longer listed, was marked not ours, or was removed' } }))
    }
  }
  for (let i = 0; i < stmts.length; i += 100) {
    const part = stmts.slice(i, i + 100)
    if (part.length) await db.batch(part as [unknown, ...unknown[]] as Parameters<typeof db.batch>[0])
  }
  out.created = plan.create.length
  out.updated = plan.update.filter((u) => !u.reopen).length
  out.reopened = plan.update.filter((u) => u.reopen).length
  out.resolved = plan.resolve.length
  return out
}

/** checkPublicAddresses for one tenant, logged instead of thrown (after an address or status change). */
export async function checkTenantAddresses(db: DB, tenantId: string): Promise<CheckResult | null> {
  try {
    return await checkPublicAddresses(db, { tenantId })
  } catch (err) {
    console.error('public addresses: blocklist check failed:', err)
    return null
  }
}

// The list leaves out addresses only agents saw, nobody confirmed, and no agent has used for this long
// (a laptop's home addresses); the nightly retention deletes them later (RETENTION_DAYS).
export const LIST_DAYS = 90
export const RETENTION_DAYS = 180
// "Shared": agents of another tenant reported the same address within this many days.
const SHARED_DAYS = 30

/** A heartbeat came from `ip`: add the address (unconfirmed) or refresh when and by whom it was last seen.
 *  Returns true when the address is new for the tenant. */
export async function recordPublicAddress(db: DB, tenantId: string, agentId: string, ip: string, now: Date): Promise<boolean> {
  // an insert that finds the address already there returns no row; that is how a new address is told from a known one
  const inserted = await db.insert(publicAddresses)
    .values({ tenantId, ip, source: 'agent', status: 'unconfirmed', firstSeen: now, lastSeen: now, lastAgentId: agentId })
    .onConflictDoNothing({ target: [publicAddresses.tenantId, publicAddresses.ip] })
    .returning({ id: publicAddresses.publicAddressId })
  if (inserted.length > 0) return true
  await db.update(publicAddresses).set({
    lastSeen: now, lastAgentId: agentId, updatedAt: now,
    firstSeen: sql`COALESCE(${publicAddresses.firstSeen}, ${now.toISOString()})`,
  }).where(and(eq(publicAddresses.tenantId, tenantId), eq(publicAddresses.ip, ip)))
  return false
}

export interface PublicAddressRow {
  public_address_id: string
  ip: string
  source: string
  status: string
  note: string | null
  first_seen: string | null
  last_seen: string | null
  last_agent: { agent_id: string; name: string } | null
  agents_now: { agent_id: string; name: string }[]
  shared: boolean
  blocklists: unknown
  checked_at: string | null
}

/** The tenant's addresses for the Network page: confirmed and hand-added ones, and those an agent used in
 *  the last LIST_DAYS. With the agents connecting from each now (its current address, checked in within
 *  2 hours; a changed address reaches the database at once, the AgentHub only answers unchanged ones) and
 *  whether another tenant's agents use it too (never which tenant). */
export async function listPublicAddresses(db: DB, tenantId: string): Promise<PublicAddressRow[]> {
  return rows<PublicAddressRow>(db, sql`
    SELECT p.public_address_id, p.ip, p.source, p.status, p.note, p.first_seen, p.last_seen,
           p.blocklists, p.checked_at,
           CASE WHEN la.agent_id IS NULL THEN NULL
                ELSE json_object('agent_id', la.agent_id, 'name', la.name) END AS last_agent,
           (SELECT json_group_array(json(x.o)) FROM (
             SELECT json_object('agent_id', a.agent_id, 'name', a.name) AS o
             FROM agents a
             WHERE a.tenant_id = p.tenant_id AND a.public_ip = p.ip AND a.retired_at IS NULL
               AND a.last_heartbeat > ${isoShift('-2 hours')}
             ORDER BY a.name) x) AS agents_now,
           EXISTS (
             SELECT 1 FROM public_addresses o
             WHERE o.ip = p.ip AND o.tenant_id <> p.tenant_id AND o.source = 'agent'
               AND o.last_seen > ${isoShift(`-${SHARED_DAYS} days`)}
           ) AS shared
    FROM public_addresses p
    LEFT JOIN agents la ON la.agent_id = p.last_agent_id
    WHERE p.tenant_id = ${tenantId}
      AND (p.status = 'ours' OR p.source = 'manual' OR p.last_seen > ${isoShift(`-${LIST_DAYS} days`)})
    ORDER BY (p.status = 'ours') DESC, (p.status = 'not_ours') ASC, p.last_seen DESC NULLS LAST, p.ip
    LIMIT 200
  `, { blocklists: 'json', last_agent: 'json', agents_now: 'json', shared: 'bool' })
}

/** Nightly retention: addresses only agents saw, nobody marked as the organisation's, unused for RETENTION_DAYS. */
export async function pruneUnusedPublicAddresses(db: DB): Promise<number> {
  const gone = await db.delete(publicAddresses)
    .where(sql`${publicAddresses.source} = 'agent' AND ${publicAddresses.status} <> 'ours' AND ${publicAddresses.lastSeen} < ${isoShift(`-${RETENTION_DAYS} days`)}`)
    .returning({ id: publicAddresses.publicAddressId })
  return gone.length
}
