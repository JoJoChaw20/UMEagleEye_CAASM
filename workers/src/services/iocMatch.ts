/**
 * Threat-intel matching against assets: raises, reopens and resolves `cti_match` alerts.
 *
 *   R5  possible compromise — a PUBLIC IP of the asset, or its full hostname (or a parent
 *       domain of it), is an IP / domain indicator, or the host of a URL indicator.
 *       Private and special-use addresses never match (they exist in every network).
 *   R6  watched software — software an event watches ("MOVEit Transfer",
 *       "log4j-core@2.14.1") is installed (agent inventory) or in the SBOM.
 *
 * Indicators follow the Step 4 rules (services/threatIntel.ts matchableSql): feed
 * entries, plus published events the asset's tenant may see; to_ids on, not on a
 * warninglist. One alert per (asset, indicator type, value), whichever feeds or events
 * name it. Runs both ways: after new evidence (scan, inventory, SBOM, asset edit) for
 * the assets concerned, and after new knowledge (nightly feeds, an event change) for
 * the tenants concerned. A match that no longer holds is resolved; one that comes back
 * reopens its resolved alert; false positives and accepted risks stay closed.
 *
 * D1 has no data-modifying CTEs, so the reconciliation is read, then written: ONE query reads what matches now (grouped per asset
 * and indicator), one reads the alerts that exist, and the difference goes out as set-based statements (rows carried as one JSON
 * parameter each chunk of 500: services/eventWrites.ts) in one db.batch, plus two statements for the alert↔indicator links shown
 * on the alert. Every write re-checks the status the read saw, so an alert a person closed meanwhile is left alone.
 */
import { sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { MAX_LIKE_PATTERN_BYTES, jsonChunks, jsonList, jx, rawStatement, rows, type Decode } from '../db/d1Sql'
import { matchableSql, refreshCveIntel, sharedBySql, type IntelScope } from './threatIntel'
import { CONFIDENCE_LEVEL_SQL } from '../lib/confidence'
import { checkPublicAddresses } from './publicAddresses'
import { urlHostSql } from './ctiSql'
import { insertEvents, refreshEvents, resolveEvents, runStatements } from './eventWrites'
import { matchAdvisoryProducts } from './advisoryProducts'

export type MatchScope = IntelScope | { assetIds: string[] }

export interface MatchResult { created: number; reopened: number; resolved: number }

// RFC 1918, loopback, link-local, CGNAT, documentation, multicast, reserved
const SPECIAL_V4 = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4']
const OCTET = '(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
const IPV4_RE = new RegExp(`^${OCTET}(\\.${OCTET}){3}$`)
// A feed entry's confidence as 3 sure / 2 likely / 1 weak: the severity of its match (lib/confidence.ts)
const CONF = sql.raw(CONFIDENCE_LEVEL_SQL)

const SPECIAL_RANGES: Array<[number, number]> = SPECIAL_V4.map((cidr) => {
  const [net, bits] = cidr.split('/')
  const base = net!.split('.').reduce((n, o) => n * 256 + Number(o), 0)
  return [base, base + 2 ** (32 - Number(bits)) - 1]
})

/** A dotted IPv4 address outside the private and special-use ranges (the ips CTE of the Postgres query: regex and inet). */
export function isPublicIpv4(ip: string): boolean {
  if (!IPV4_RE.test(ip)) return false
  const n = ip.split('.').reduce((acc, o) => acc * 256 + Number(o), 0)
  return !SPECIAL_RANGES.some(([lo, hi]) => n >= lo && n <= hi)
}

function assetScope(scope: MatchScope): SQL {
  if ('assetIds' in scope) {
    return scope.assetIds.length ? sql`a.asset_id IN ${jsonList(scope.assetIds)}` : sql`false`
  }
  if ('assetId' in scope) return sql`a.asset_id = ${scope.assetId}`
  if ('tenantId' in scope) return sql`a.tenant_id = ${scope.tenantId}`
  return sql`true`
}

/** One asset's match with one indicator, over every feed entry and event that names it (SQL aggregates, arrays finished here). */
interface Matched {
  asset_id: string; itype: string; ivalue: string; matched_on: string; observed: string; kind: string; sev: number
  sources: string[]; titles: string[]; event_ids: string[]; shared_by: string[]
}
const MATCHED_DECODE = { sev: 'int', sources: 'json', titles: 'json', event_ids: 'json', shared_by: 'json' } satisfies Decode<Matched>

interface Existing {
  event_id: string; asset_id: string; tenant_id: string; status: string; severity: string
  details: Record<string, unknown>; itype: string | null; ivalue: string | null
}

const SEVERITIES = ['low', 'medium', 'high', 'critical']
const REOPEN_NOTE = 'Reopened: the indicator matches this asset again'
const RESOLVE_NOTE = 'Auto-resolved: the indicator no longer matches (removed, unpublished, or the asset changed)'
const sortedUnique = (list: string[]) => [...new Set(list)].sort()

/** jsonb equality: same keys and values whatever the key order; arrays by position. */
function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((v, i) => sameJson(v, b[i]))
  const x = a as Record<string, unknown>
  const y = b as Record<string, unknown>
  const keys = Object.keys(x)
  return keys.length === Object.keys(y).length && keys.every((k) => k in y && sameJson(x[k], y[k]))
}

const keyOf = (assetId: string, itype: string, ivalue: string) => JSON.stringify([assetId, itype, ivalue])

/** Assets matched per statement. The query's cost grows with the assets it covers, so a big scope runs in slices (D1 resets a database whose query runs too long). */
export const MATCH_CHUNK = 200

export async function matchIocs(db: DB, scope: MatchScope, opts: { chunk?: number } = {}): Promise<MatchResult> {
  const inScope = assetScope(scope)
  const found = await findMatches(db, scope, opts.chunk ?? MATCH_CHUNK)

  const wanted = new Map<string, { m: Matched; severity: string; details: Record<string, unknown> }>()
  for (const m of found) {
    if (m.itype === 'ip' && !isPublicIpv4(m.ivalue)) continue
    wanted.set(keyOf(m.asset_id, m.itype, m.ivalue), {
      m, severity: SEVERITIES[m.sev - 1]!,
      details: {
        indicator_type: m.itype, indicator_value: m.ivalue,
        matched_on: m.matched_on, observed: m.observed, match_kind: m.kind,
        rule: m.kind === 'watchlist' ? 'R6' : 'R5',
        sources: sortedUnique(m.sources), ti_event_titles: sortedUnique(m.titles),
        ti_event_ids: sortedUnique(m.event_ids), shared_by: sortedUnique(m.shared_by),
      },
    })
  }

  // The alerts that exist. Sightings (R7, routes/sightings.ts) come from the agent and are closed by people; malicious
  // packages (R8) are kept by services/maliciousPackages.ts, public addresses (R11) by services/publicAddresses.ts,
  // advisory products (R12, a watchlist kind) by services/advisoryProducts.ts.
  const existing = await rows<Existing>(db, sql`
    SELECT e.event_id AS event_id, e.asset_id AS asset_id, a.tenant_id AS tenant_id, e.status AS status, e.severity AS severity,
           e.details AS details, e.details->>'indicator_type' AS itype, e.details->>'indicator_value' AS ivalue
    FROM events e JOIN assets a ON a.asset_id = e.asset_id
    WHERE e.event_type = 'cti_match' AND ${inScope}
      AND COALESCE(e.details->>'match_kind', '') NOT IN ('sighting', 'malicious_package', 'public_address')
      AND COALESCE(e.details->>'rule', '') <> 'R12'
  `, { details: 'json' } satisfies Decode<Existing>)

  const have = new Set<string>()
  const refresh: Array<{ ex: Existing; want: { severity: string; details: Record<string, unknown> } }> = []
  const close: Existing[] = []
  for (const ex of existing) {
    const want = ex.itype !== null && ex.ivalue !== null ? wanted.get(keyOf(ex.asset_id, ex.itype, ex.ivalue)) : undefined
    if (want) {
      have.add(keyOf(ex.asset_id, ex.itype!, ex.ivalue!))
      const merged = { ...ex.details, ...want.details }
      if (['open', 'in_progress', 'resolved'].includes(ex.status)
        && (ex.status === 'resolved' || !sameJson(ex.details, merged) || ex.severity !== want.severity)) {
        refresh.push({ ex, want: { severity: want.severity, details: merged } })
      }
    } else if (ex.status === 'open' || ex.status === 'in_progress') {
      close.push(ex)
    }
  }
  const now = new Date()
  const create = [...wanted].filter(([key]) => !have.has(key)).map(([, w]) => w)
  const reopened = refresh.filter((r) => r.ex.status === 'resolved')

  const stmts: unknown[] = [
    ...insertEvents(db, create.map((w) => ({
      assetId: w.m.asset_id, eventType: 'cti_match' as const, severity: w.severity, details: w.details, firstSeen: now, lastSeen: now,
    }))),
    // an alert already resolved comes back open (status back, occurrences + 1, resolution note), others only refresh
    ...refreshEvents(db, refresh.map((r) => ({
      eventId: r.ex.event_id, severity: r.want.severity, details: r.want.details, lastSeen: now,
      bump: r.ex.status === 'resolved', ...(r.ex.status === 'resolved' ? { reopen: { note: REOPEN_NOTE } } : {}),
    })), now, ['open', 'in_progress', 'resolved']),
    ...resolveEvents(db, close.map((c) => c.event_id), RESOLVE_NOTE, now, ['open', 'in_progress']),
    // What matching did on its own goes in the alert's activity (user_id NULL = system); only for a row the statements above wrote
    ...auditRows(db, now, [
      ...reopened.map((r) => ({ eventId: r.ex.event_id, tenantId: r.ex.tenant_id, prev: 'resolved', next: 'open', note: 'the indicator matches this asset again' })),
      ...close.map((c) => ({ eventId: c.event_id, tenantId: c.tenant_id, prev: c.status, next: 'resolved', note: 'the indicator no longer matches (removed, unpublished, or the asset changed)' })),
    ]),
  ]
  await runStatements(db, stmts)
  await linkMatchIndicators(db, inScope)
  // R12: programs an advisory names in a vulnerable version (its own alerts; a failure is logged, R6's work stands)
  let r12: MatchResult = { created: 0, reopened: 0, resolved: 0 }
  try {
    r12 = await matchAdvisoryProducts(db, scope)
  } catch (err) {
    console.error('threat intel: matching advisory products (R12) failed:', err)
  }
  return { created: create.length + r12.created, reopened: reopened.length + r12.reopened, resolved: close.length + r12.resolved }
}

/**
 * What matches now, for the assets in `scope`, read `chunk` assets at a time (one asset's rows are never split, so each one's matches are
 * complete). Exported for the differential test; callers use matchIocs.
 */
export async function findMatches(db: DB, scope: MatchScope, chunk: number): Promise<Matched[]> {
  const ids = await rows<{ asset_id: string }>(db, sql`SELECT a.asset_id FROM assets a WHERE ${assetScope(scope)} ORDER BY a.asset_id`)
  const out: Matched[] = []
  const size = Number.isFinite(chunk) ? Math.max(1, Math.floor(chunk)) : MATCH_CHUNK // 0, negative or NaN would never advance
  for (let i = 0; i < ids.length; i += size) {
    out.push(...await rows<Matched>(db, matchSql(scope, ids.slice(i, i + size).map((r) => r.asset_id)), MATCHED_DECODE))
  }
  return out
}

/** The matching query for these assets (all of them in `scope`, narrowed to `assetIds`). Exported for the plan test. */
export function matchSql(scope: MatchScope, assetIds: string[]): SQL {
  const inScope = sql`${assetScope(scope)} AND a.asset_id IN ${jsonList(assetIds)}`
  const visibleTo = (alias: string) => matchableSql(sql.raw(`${alias}.tenant_id`))
  const sharedBy = (alias: string) => sharedBySql(sql.raw(`${alias}.tenant_id`))

  // the name followed by a space and more ("MOVEit Transfer 2023"): a pattern made of the indicator's own value, with the escape Postgres read it with.
  // D1 refuses a LIKE pattern over 50 bytes (and the whole statement with it), so a longer name is compared as plain text: the
  // name and a space, any case (a _ or % in such a name is then a literal). CASE evaluates only the branch it picks.
  const likeThenMore = sql`lower(so.name) LIKE lower(c.sw_name) || ' %' ESCAPE '\\'` // d1-lint-ok: the pattern is the indicator's value, not a column
  const nameThenMore = sql`(CASE WHEN length(CAST(lower(c.sw_name) || ' %' AS BLOB)) <= ${sql.raw(String(MAX_LIKE_PATTERN_BYTES))} THEN ${likeThenMore}
    ELSE substr(lower(so.name), 1, length(c.sw_name) + 1) = lower(c.sw_name) || ' ' END)`
  // What matches now. Public IPv4 is checked on the result (isPublicIpv4): an `ip` match's value is the address itself.
  return sql`
    WITH RECURSIVE s AS (
      SELECT a.asset_id, a.tenant_id, a.ip_address, a.hostname FROM assets a WHERE ${inScope}
    ),
    -- What each asset shows: IPs, full hostnames (and their parent domains), software.
    ips AS (
      SELECT DISTINCT asset_id, tenant_id, ip FROM (
        SELECT s.asset_id, s.tenant_id, s.ip_address AS ip FROM s
        UNION ALL
        SELECT s.asset_id, s.tenant_id, ad.ip_address FROM s
        JOIN asset_addresses ad ON ad.asset_id = s.asset_id AND ad.ended_at IS NULL
      ) x
      WHERE ip IS NOT NULL
    ),
    -- a name of letters, digits and hyphens in two or more dot-separated labels, with one dot at the end at most
    hosts AS (
      SELECT h.asset_id, h.tenant_id, lower(h.name) AS host FROM (
        SELECT s.asset_id, s.tenant_id, s.hostname,
               CASE WHEN s.hostname GLOB '*.' THEN substr(s.hostname, 1, length(s.hostname) - 1) ELSE s.hostname END AS name
        FROM s
      ) h
      WHERE h.hostname NOT GLOB '*[^A-Za-z0-9.-]*' AND h.hostname NOT GLOB '.*' AND h.hostname NOT GLOB '*..*' AND h.name GLOB '*.*'
    ),
    suffixes(asset_id, tenant_id, host, name) AS (            -- mail.company.my -> mail.company.my, company.my
      SELECT asset_id, tenant_id, host, host FROM hosts
      UNION ALL
      SELECT asset_id, tenant_id, host, substr(name, instr(name, '.') + 1) FROM suffixes
      WHERE instr(substr(name, instr(name, '.') + 1), '.') > 0
    ),
    soft AS (
      SELECT s.asset_id, s.tenant_id, 'software' AS matched_on, sw.name AS name, sw.version AS version FROM s
      JOIN asset_software sw ON sw.asset_id = s.asset_id
      UNION ALL
      SELECT s.asset_id, s.tenant_id, 'package', d.name, d.version FROM s
      JOIN dependencies d ON d.asset_id = s.asset_id
    ),
    -- The host of every URL indicator, worked out ONCE (MATERIALIZED: the host read is a long expression, and left inline SQLite ran it
    -- again for every (URL, asset) pair). The join below starts from the hosts of the assets and looks the URLs up by host.
    url_hosts AS MATERIALIZED (
      SELECT c.indicator_id AS indicator_id, ${urlHostSql(sql`c.value`)} AS url_host
      FROM cti_indicators c WHERE c.indicator_type = 'url'
    ),
    -- "name" or "@scope/name", then an optional "@version" (the rest of the value)
    sw_parts AS (
      SELECT c.*, CASE WHEN substr(c.value, 1, 1) = '@' THEN '@' ELSE '' END AS pre,
             CASE WHEN substr(c.value, 1, 1) = '@' THEN substr(c.value, 2) ELSE c.value END AS body
      FROM cti_indicators c WHERE c.indicator_type = 'software'
    ),
    sw_iocs AS (
      SELECT p.*,
             CASE WHEN instr(p.body, '@') = 0 THEN (CASE WHEN p.body <> '' THEN p.pre || p.body END)
                  WHEN instr(p.body, '@') > 1 THEN p.pre || substr(p.body, 1, instr(p.body, '@') - 1) END AS sw_name,
             CASE WHEN instr(p.body, '@') > 1 THEN NULLIF(substr(p.body, instr(p.body, '@') + 1), '') END AS sw_version
      FROM sw_parts p
    ),
    hit AS (
      SELECT ips.asset_id, ips.tenant_id, c.indicator_type AS itype, c.value AS ivalue,
             'ip' AS matched_on, ips.ip AS observed, 'ioc' AS kind, c.source, c.ti_event_id, te.title, te.threat_level AS level,
             ${CONF} AS conf_level, ${sharedBy('ips')} AS shared_by
      FROM ips JOIN cti_indicators c ON c.indicator_type = 'ip' AND c.value = ips.ip
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE ${visibleTo('ips')}
      UNION ALL
      SELECT sx.asset_id, sx.tenant_id, 'domain', c.value, 'hostname', sx.host, 'ioc', c.source, c.ti_event_id, te.title, te.threat_level, ${CONF}, ${sharedBy('sx')}
      -- CROSS JOIN: start from the asset's own few names and look each up in idx_cti_type_value (the other way round scanned them per domain)
      FROM suffixes sx CROSS JOIN cti_indicators c ON c.indicator_type = 'domain' AND c.value = sx.name
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE ${visibleTo('sx')}
      UNION ALL
      SELECT h.asset_id, h.tenant_id, 'url', c.value, 'hostname', h.host, 'ioc', c.source, c.ti_event_id, te.title, te.threat_level, ${CONF}, ${sharedBy('h')}
      FROM hosts h CROSS JOIN url_hosts uh ON uh.url_host = h.host
      JOIN cti_indicators c ON c.indicator_id = uh.indicator_id
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE ${visibleTo('h')}
      UNION ALL
      SELECT so.asset_id, so.tenant_id, 'software', c.value, so.matched_on,
             so.name || COALESCE(' ' || so.version, ''), 'watchlist', c.source, c.ti_event_id, te.title, te.threat_level, ${CONF}, ${sharedBy('so')}
      FROM soft so
      JOIN sw_iocs c ON c.indicator_type = 'software'
        AND (lower(so.name) = lower(c.sw_name) OR ${nameThenMore})
        -- a version is the value's version or a release under it (2.14 covers 2.14.1); compared case-sensitively
        AND (c.sw_version IS NULL
             OR so.version = c.sw_version
             OR substr(so.version, 1, length(c.sw_version) + 1) = c.sw_version || '.')
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE ${visibleTo('so')}
    )
    -- One alert per (asset, indicator): its severity is the highest any source gives it
    -- (feed entries by their confidence, lib/confidence.ts: high, medium or low; events: their
    -- threat level, one step up for IOCs).
    SELECT asset_id, itype, ivalue,
           min(matched_on) AS matched_on, min(observed) AS observed, min(kind) AS kind,
           max(CASE WHEN ti_event_id IS NULL THEN conf_level
                    ELSE (CASE level WHEN 'high' THEN 4 WHEN 'medium' THEN 3 ELSE 2 END) END
               - CASE WHEN kind = 'watchlist' AND ti_event_id IS NOT NULL AND level = 'high' THEN 1 ELSE 0 END) AS sev,
           json_group_array(DISTINCT COALESCE(title, source)) AS sources,
           json_group_array(DISTINCT title) FILTER (WHERE title IS NOT NULL) AS titles,
           json_group_array(DISTINCT ti_event_id) FILTER (WHERE ti_event_id IS NOT NULL) AS event_ids,
           -- the other tenants whose shared events name it ("Shared by", services/threatIntel.ts)
           json_group_array(DISTINCT shared_by) FILTER (WHERE shared_by IS NOT NULL) AS shared_by
    FROM hit GROUP BY asset_id, itype, ivalue
  `
}

/** The activity rows of alerts matching changed: one INSERT ... SELECT per chunk, written only for an alert updated by this run (its updated_at is `stamp`). */
function auditRows(db: DB, stamp: Date, list: Array<{ eventId: string; tenantId: string; prev: string; next: string; note: string }>) {
  return jsonChunks(list).map((chunk) => rawStatement(db, sql`
    INSERT INTO audit_logs (user_id, tenant_id, action_type, target_entity, previous_state, new_state)
    SELECT NULL, ${jx('tenantId')}, 'alert_auto', ${jx('eventId')}, json_object('status', ${jx('prev')}),
           json_object('status', ${jx('next')}, 'note', ${jx('note')})
    FROM json_each(${chunk}) j
    WHERE (SELECT e.updated_at FROM events e WHERE e.event_id = ${jx('eventId')}) = ${stamp.toISOString()}`))
}

/** What a refresh did, so the page can say it: threat-intel alerts opened, reopened and resolved, and
 *  open CVE / service alerts that stayed open but gained or lost a threat-intel or KEV mark (those
 *  do not show as new or closed on the Alerts page, so one total read as "missing" alerts). */
export interface AlertChange { total: number; opened: number; reopened: number; resolved: number; marked: number }

/** After a change to what intel `scope` may use (an event changed, a tenant opted in or out of shared
 *  events): refresh the CVE alerts and re-match the assets. A failing half is logged, not thrown
 *  (the change itself is saved). */
export async function refreshIntelAlerts(db: DB, scope: IntelScope): Promise<AlertChange> {
  const out: AlertChange = { total: 0, opened: 0, reopened: 0, resolved: 0, marked: 0 }
  try {
    out.marked = await refreshCveIntel(db, scope)
  } catch (err) {
    console.error('threat intel: refreshing CVE alerts failed:', err)
  }
  try {
    const m = await matchIocs(db, scope)
    out.opened = m.created
    out.reopened = m.reopened
    out.resolved = m.resolved
  } catch (err) {
    console.error('threat intel: matching assets failed:', err)
  }
  // An event naming the organisation's own public address (R11).
  if (!('assetId' in scope)) {
    try {
      const p = await checkPublicAddresses(db, scope)
      out.opened += p.created
      out.reopened += p.reopened
      out.resolved += p.resolved
    } catch (err) {
      console.error('threat intel: checking public addresses failed:', err)
    }
  }
  out.total = out.opened + out.reopened + out.resolved + out.marked
  return out
}

/** Link each open cti_match alert to the matchable indicators it is about (shown on the
 *  alert); drop links that no longer hold. */
async function linkMatchIndicators(db: DB, inScope: SQL): Promise<void> {
  const matchable = matchableSql(sql`a.tenant_id`)
  await db.run(sql`
    DELETE FROM event_cti_indicators WHERE rowid IN (
      SELECT l.rowid FROM event_cti_indicators l
      JOIN events e ON e.event_id = l.event_id
      JOIN assets a ON a.asset_id = e.asset_id
      JOIN cti_indicators c ON c.indicator_id = l.indicator_id
      LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
      WHERE e.event_type = 'cti_match' AND ${inScope}
        AND (e.status NOT IN ('open', 'in_progress') OR NOT ${matchable}))
  `)
  await db.run(sql`
    INSERT INTO event_cti_indicators (event_id, indicator_id)
    SELECT e.event_id, c.indicator_id
    FROM events e
    JOIN assets a ON a.asset_id = e.asset_id
    JOIN cti_indicators c ON c.indicator_type = e.details->>'indicator_type' AND c.value = e.details->>'indicator_value'
    LEFT JOIN ti_events te ON te.ti_event_id = c.ti_event_id
    WHERE e.event_type = 'cti_match' AND e.status IN ('open', 'in_progress') AND ${inScope} AND ${matchable}
    ON CONFLICT DO NOTHING
  `)
}
