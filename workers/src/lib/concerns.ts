import { and, eq, or, sql, type SQL } from 'drizzle-orm'
import { inJson } from '../db/d1Sql'
import { events, assets } from '../db/schema.d1'

// "Concerns" are the handful of alert categories a security engineer should look
// at before the general backlog. One definition, used by the dashboard cards,
// the alerts page counts and the GET /events?concern= filter, so the number on a
// card always equals the length of the list it opens.
//
// All conditions require `assets` to be joined on events.asset_id.

export const CONCERN_IDS = ['threat_intel', 'exposed_services', 'identity', 'exploitable', 'new_devices'] as const
export type ConcernId = typeof CONCERN_IDS[number]

// EPSS at or above this = meaningful chance of exploitation within 30 days
export const EPSS_LIKELY = 0.1

// JSON true only (SQLite's ->> turns it into 1; json_type tells it from a string "true" or the number 1)
const hasCtiMatch = sql`json_type(${events.details}, '$.has_cti_match') = 'true'`
// A feed naming a CVE (CISA KEV, later MyCERT advisories) says the flaw is exploited in
// the wild, not that this asset was attacked, so those CVE alerts are 'exploitable'.
const isCve = eq(events.eventType, 'cve_detected')
// cti_match on watched software (rule R6) is exposure, not compromise
const isWatchlist = and(eq(events.eventType, 'cti_match'), sql`${events.details}->>'match_kind' = 'watchlist'`)!
const isExploitedPatch = and(eq(events.eventType, 'os_patch_missing'),
  sql`COALESCE(CAST(${events.details}->>'exploited' AS INTEGER), 0) > 0`)!
const isExploitedService = and(eq(events.eventType, 'vulnerable_service'), sql`json_type(${events.details}, '$.kev') = 'true'`)!
// SBOM package alerts keep their worst CVE's EPSS as max_epss; other alerts as epss_score
const epssAtLeast = (v: number) => sql`(CASE
  WHEN json_type(${events.details}, '$.max_epss') IN ('integer', 'real') THEN CAST(${events.details}->>'max_epss' AS REAL)
  WHEN json_type(${events.details}, '$.epss_score') IN ('integer', 'real') THEN CAST(${events.details}->>'epss_score' AS REAL)
  ELSE 0 END) >= ${v}`

export function concernCondition(id: ConcernId): SQL {
  switch (id) {
    case 'threat_intel':
      // a threat-intel match on the device itself (an indicator seen or listed), not watched software. A vulnerable
      // service's has_cti_match only says one of its CVEs is exploited somewhere (lib/serviceIdentity.ts: kev > 0):
      // that is an exploited flaw to patch ('exploitable'), not a possible compromise
      return and(eq(events.eventType, 'cti_match'), sql`COALESCE(${events.details}->>'match_kind', '') <> 'watchlist'`)!
    case 'exposed_services':
      // Risky/low ports newly opened (severity already folds in risky port and
      // internet exposure), a risky setup an active scan saw (Telnet, a database without a
      // password, RDP from the internet: lib/exposureRules.ts), a service version with known
      // CVEs (services/serviceCves.ts), or a host that just became internet-facing.
      return or(
        and(inJson(events.eventType, ['port_opened', 'exposure', 'vulnerable_service']), inJson(events.severity, ['critical', 'high'])),
        and(eq(events.eventType, 'config_change'),
          sql`${events.details}->>'changed_attribute' = 'internet_facing'`,
          sql`json_type(${events.details}, '$.to') = 'true'`),
      )!
    case 'identity':
      return and(eq(events.eventType, 'config_change'),
        sql`${events.details}->>'changed_attribute' IN ('mac_address', 'hostname')`)!
    case 'exploitable':
      // A Windows machine missing a fix for a CVE Microsoft says is exploited counts too
      // and a service version with an exploited CVE (CISA KEV or MyCERT: services/threatIntel.ts refreshServiceKev)
      return or(isWatchlist, isExploitedPatch, isExploitedService, and(isCve, or(
        hasCtiMatch,
        epssAtLeast(EPSS_LIKELY),
        and(eq(events.severity, 'critical'), eq(assets.isInternetFacing, true)),
      )))!
    case 'new_devices':
      return eq(events.eventType, 'new_device')
  }
}

export function isConcernId(v: string | undefined): v is ConcernId {
  return !!v && (CONCERN_IDS as readonly string[]).includes(v)
}

// One SELECT list computing every concern count with FILTER clauses.
export const concernCountColumns = Object.fromEntries(
  CONCERN_IDS.map(id => [id, sql<number>`count(*) filter (where ${concernCondition(id)})`]),
) as Record<ConcernId, SQL<number>>
