/**
 * R12 on the database: MyCERT advisories' affected products against the programs installed on the assets
 * (lib/advisoryProducts.ts decides; this loads, matches and writes). Runs at the end of every threat-intel
 * match (services/iocMatch.ts matchIocs): after an inventory, SBOM or scan upload for those assets, and nightly
 * for all of them after the feeds. One cti_match alert per (asset, advisory, product), a watchlist kind (exposure,
 * not compromise) with rule R12; R6's matching leaves these alerts alone.
 */
import { sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { jsonList, rows, type Decode } from '../db/d1Sql'
import {
  PRODUCT_KNOWLEDGE, advisoryHits, groupHits, planR12, r12Details, r12Severity, type Installed, type ProductKnowledge, type R12Have, type R12Want,
} from '../lib/advisoryProducts'
import { mycertAdvisoryUrl } from '../lib/mycert'
import { insertEvents, refreshEvents, resolveEvents, runStatements } from './eventWrites'
import type { MatchResult, MatchScope } from './iocMatch'

const REOPEN_NOTE = 'Reopened: an advisory names this program in a vulnerable version again'
const RESOLVE_NOTE = 'Auto-resolved: the program was updated past the advisory\'s fixed version, or removed'

function scopeSql(scope: MatchScope): SQL {
  if ('assetIds' in scope) return scope.assetIds.length ? sql`a.asset_id IN ${jsonList(scope.assetIds)}` : sql`false`
  if ('assetId' in scope) return sql`a.asset_id = ${scope.assetId}`
  if ('tenantId' in scope) return sql`a.tenant_id = ${scope.tenantId}`
  return sql`true`
}

/** Only the programs a product in the knowledge file can be: one condition per installed name. */
function installedSql(k: ProductKnowledge): SQL {
  const names = [...new Set(Object.values(k).flatMap((e) => e.installed.map((p) => p.toLowerCase())))]
  if (!names.length) return sql`false`
  // GLOB on a lower-cased name; * is the only wildcard the knowledge uses ([ and ? never appear in a display name pattern there)
  return sql.join(names.map((p) => (p.endsWith('*') ? sql`lower(sw.name) GLOB ${p}` : sql`lower(sw.name) = ${p}`)), sql` OR `)
}

export async function matchAdvisoryProducts(db: DB, scope: MatchScope, k: ProductKnowledge = PRODUCT_KNOWLEDGE): Promise<MatchResult> {
  const inScope = scopeSql(scope)
  const advisories = await rows<{ id: string; external_id: string; title: string; threat_level: string | null; exploited: number; lines: string[] | null; products: string[] | null }>(db, sql`
    SELECT ti_event_id AS id, external_id, title, threat_level,
           COALESCE(json_array_length(exploited_cves), 0) > 0 AS exploited,
           json_extract(source_meta, '$.affected_lines') AS lines, json_extract(source_meta, '$.products') AS products
    FROM ti_events WHERE origin = 'mycert' AND status = 'published'`, { lines: 'json', products: 'json' } as Decode<{ lines: string[] | null; products: string[] | null }>)

  const installed = await rows<{ asset_id: string; name: string; version: string | null }>(db, sql`
    SELECT sw.asset_id, sw.name, sw.version FROM asset_software sw JOIN assets a ON a.asset_id = sw.asset_id
    WHERE ${inScope} AND (${installedSql(k)})`)
  const programs: Installed[] = installed.map((r) => ({ assetId: r.asset_id, name: r.name, version: r.version }))

  const want: R12Want[] = []
  if (programs.length) {
    for (const ev of advisories) {
      // advisories saved before 22 Dec have only the first column of their table (products)
      const lines = ev.lines?.length ? ev.lines : (ev.products ?? [])
      const exploited = Number(ev.exploited) === 1
      // one alert per device and product, every installed copy inside
      for (const group of groupHits(advisoryHits(lines, programs, k, ev.title))) {
        const details = r12Details(group, { id: ev.id, externalId: ev.external_id, title: ev.title, exploited, url: mycertAdvisoryUrl(ev.external_id) })
        want.push({ assetId: group[0]!.assetId, value: String(details.indicator_value), severity: r12Severity(ev.threat_level, exploited), details })
      }
    }
  }

  const haveRows = await rows<{ event_id: string; asset_id: string; status: string; severity: string; details: Record<string, unknown> }>(db, sql`
    SELECT e.event_id, e.asset_id, e.status, e.severity, e.details FROM events e JOIN assets a ON a.asset_id = e.asset_id
    WHERE e.event_type = 'cti_match' AND e.details->>'rule' = 'R12' AND ${inScope}
    ORDER BY (e.status IN ('open', 'in_progress')) DESC, e.last_seen DESC`, { details: 'json' })
  const have: R12Have[] = haveRows.map((r) => ({ eventId: r.event_id, assetId: r.asset_id, value: String(r.details?.indicator_value ?? ''),
    status: r.status, severity: r.severity, details: r.details ?? {} }))

  const plan = planR12(want, have)
  const now = new Date()
  await runStatements(db, [
    ...insertEvents(db, plan.create.map((w) => ({ assetId: w.assetId, eventType: 'cti_match' as const, severity: w.severity, details: w.details, firstSeen: now, lastSeen: now }))),
    ...refreshEvents(db, plan.refresh.map((r) => ({ eventId: r.eventId, severity: r.want.severity, details: r.want.details, lastSeen: now,
      bump: r.reopen, ...(r.reopen ? { reopen: { note: REOPEN_NOTE } } : {}) })), now, ['open', 'in_progress', 'resolved']),
    ...resolveEvents(db, plan.resolve, RESOLVE_NOTE, now, ['open', 'in_progress']),
  ])
  return { created: plan.create.length, reopened: plan.refresh.filter((r) => r.reopen).length, resolved: plan.resolve.length }
}
