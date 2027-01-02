/**
 * mycertAdvisories.ts - MyCERT's published advisories (services/mycert.ts stores them with no tenant), newest
 * first, each with the devices and open alerts it drives where `here` allows, through the alert-indicator links
 * (event_cti_indicators) and rule R12's named-program alerts. About 150 advisories a year: read in one query. Used by GET /cti/mycert and the chat's
 * get_section "mycert".
 */
import { sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { rows as sqlRows, type Decode } from '../db/d1Sql'
import { MYCERT_ORIGIN } from '../lib/mycert'

export type MycertAdvisory = Awaited<ReturnType<typeof listMycertAdvisories>>[number]
export type MycertSummary = ReturnType<typeof mycertSummary>

/** The open alerts an advisory `te` drives, with their devices: those linked through one of its indicators (a CVE,
 *  an IOC), rule R12's, which name the advisory in details.ti_event_ids instead (an installed program the
 *  advisory names: lib/advisoryProducts.ts r12Details), and SBOM package alerts that carry it (R12 folded into the
 *  package alert of the same program and version: details.advisories). */
const driven = (here: SQL) => sql`
  SELECT e.event_id, e.asset_id
    FROM cti_indicators c
    JOIN event_cti_indicators l ON l.indicator_id = c.indicator_id
    JOIN events e ON e.event_id = l.event_id AND e.status IN ('open', 'in_progress')
    JOIN assets a ON a.asset_id = e.asset_id
   WHERE c.ti_event_id = te.ti_event_id AND ${here}
  UNION
  SELECT e.event_id, e.asset_id
    FROM events e
    JOIN assets a ON a.asset_id = e.asset_id
   WHERE e.event_type = 'cti_match' AND e.status IN ('open', 'in_progress') AND json_extract(e.details, '$.rule') = 'R12'
     AND EXISTS (SELECT 1 FROM json_each(e.details, '$.ti_event_ids') j WHERE j.value = te.ti_event_id) AND ${here}
  UNION
  SELECT e.event_id, e.asset_id
    FROM events e
    JOIN assets a ON a.asset_id = e.asset_id
   WHERE e.event_type = 'cve_detected' AND e.status IN ('open', 'in_progress')
     AND EXISTS (SELECT 1 FROM json_each(e.details, '$.advisories') j WHERE json_extract(j.value, '$.id') = te.ti_event_id) AND ${here}`

/** Every published MyCERT advisory, newest first (no date last); `here` limits the devices and alerts counted
 *  (a condition on the joined assets `a`). Each carries `_cves`, its CVE ids, for a caller's search. */
export async function listMycertAdvisories(db: DB, here: SQL) {
  type Row = {
    event_id: string; external_id: string; title: string; description: string | null; threat_level: string
    published_at: string | null; exploited_cves: string[]; source_meta: Record<string, unknown> | null; tags: string[]
    cve_count: number; ioc_count: number; cves: string[] | null; devices: number; alerts: number
  }
  const advisoryRows = await sqlRows<Row>(db, sql`
    SELECT te.ti_event_id AS event_id, te.external_id, te.title, te.description, te.threat_level, te.published_at,
           COALESCE(te.exploited_cves, '[]') AS exploited_cves, te.source_meta, te.tags,
           (SELECT count(*) FROM cti_indicators c WHERE c.ti_event_id = te.ti_event_id AND c.indicator_type = 'cve') AS cve_count,
           (SELECT count(*) FROM cti_indicators c WHERE c.ti_event_id = te.ti_event_id AND c.indicator_type <> 'cve') AS ioc_count,
           (SELECT json_group_array(c.value) FROM cti_indicators c WHERE c.ti_event_id = te.ti_event_id AND c.indicator_type = 'cve') AS cves,
           (SELECT count(DISTINCT x.asset_id) FROM (${driven(here)}) x) AS devices,
           (SELECT count(DISTINCT x.event_id) FROM (${driven(here)}) x) AS alerts
    FROM ti_events te
    WHERE te.origin = ${MYCERT_ORIGIN} AND te.status = 'published'
    ORDER BY te.published_at DESC NULLS LAST, te.external_id DESC
  `, { exploited_cves: 'json', source_meta: 'json', tags: 'json', cves: 'json' } satisfies Decode<Row>)
  return advisoryRows.map((r) => {
    const meta = r.source_meta ?? {}
    return {
      event_id: r.event_id,
      id: r.external_id,
      title: r.title,
      // the title without "MyCERT MA-1506: "
      headline: r.title.replace(/^MyCERT MA-\d+:\s*/, ''),
      summary: (r.description ?? '').split('\n\nSource:')[0]!.slice(0, 600),
      published_at: r.published_at,
      threat_level: r.threat_level,
      kind: meta['kind'] ?? null,
      rating: meta['rating'] ?? null,
      url: meta['url'] ?? null,
      products: Array.isArray(meta['products']) ? meta['products'] : [],
      cve_count: r.cve_count,
      exploited_cves: r.exploited_cves,
      ioc_count: r.ioc_count,
      devices: r.devices,
      alerts: r.alerts,
      _cves: r.cves ?? [],
    }
  })
}

/** The page's tiles: how many, in the last 30 days, touching a device, naming an exploited CVE, both, and the newest date. */
export function mycertSummary(all: MycertAdvisory[]) {
  const monthAgo = Date.now() - 30 * 86_400_000
  return {
    total: all.length,
    last_30d: all.filter((a) => a.published_at && new Date(a.published_at).getTime() >= monthAgo).length,
    affecting: all.filter((a) => a.devices > 0).length,
    exploited: all.filter((a) => a.exploited_cves.length > 0).length,
    exploited_affecting: all.filter((a) => a.devices > 0 && a.exploited_cves.length > 0).length,
    newest_at: all[0]?.published_at ?? null,
  }
}
