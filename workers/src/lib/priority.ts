import { sql } from 'drizzle-orm'
import { NOW_ISO } from '../db/d1Sql'
import { events, assets } from '../db/schema.d1'
import { RISKY_PORTS } from './exposure'
import { EFFORT_HOURS, FIX_FAILED_BUMP, SLA_DEFAULTS } from './alertRank'

// Triage order for the Alerts queue, the dashboard, reports and the assistant: the SQL form of
// lib/alertRank.ts (tier, then a 0-100 score comparable across alert types; read that file for
// the rules). priorityExpr is one number, higher first: (5 - tier) x 1000 + score, so every
// caller that sorts by it follows the tiers, and tierOfPriority() reads the tier back.
// alertRank.test.ts checks these expressions against the pure functions.
//
// Requires `assets` to be joined on events.asset_id.

// The key is written into the SQL, not bound: these expressions repeat many times in one query and D1 allows 100 parameters.
const d = (key: string) => sql`${events.details}->>${sql.raw(`'${key.replace(/[^a-z_]/g, '')}'`)}`
const num = (key: string) => sql`COALESCE(CAST(${d(key)} AS REAL), 0)`
// SQLite's ->> turns a JSON true into 1, where Postgres gave the text 'true'; a string "true" stays text.
// ...or a MyCERT advisory a package alert carries (details.advisories, R12 folded in) says the flaw is exploited
const KEV = sql`(${d('kev')} = 'true' OR json_type(${events.details}, '$.kev') = 'true' OR ${num('kev_count')} > 0
  OR EXISTS (SELECT 1 FROM json_each(${events.details}, '$.advisories') x WHERE json_type(x.value, '$.exploited') = 'true'))`
// offline AI triage, or a package knowledge rule (lib/packageTriage.ts, run 'rule'), judged the package unlikely to be
// exploitable on this host (lib/aiTriage.ts)
const AI_UNLIKELY = sql`(json_extract(${events.details}, '$.ai_triage.exploitability') = 'unlikely_on_this_host')`
// a package an advisory calls malicious (details.malware); the score an AI "likely" verdict lifts it to (lib/alertRank.ts)
const MALWARE = sql`(COALESCE(json_extract(${events.details}, '$.malware'), 0) = 1 AND json_extract(${events.details}, '$.malware_scope') = 'version')`
const NAME_MALWARE = sql`(COALESCE(json_extract(${events.details}, '$.malware'), 0) = 1 AND COALESCE(json_extract(${events.details}, '$.malware_scope'), '') <> 'version')`
const AI_LIKELY_FLOOR = sql`(CASE WHEN json_extract(${events.details}, '$.ai_triage.exploitability') = 'likely' THEN
  CASE json_extract(${events.details}, '$.ai_triage.confidence') WHEN 'high' THEN 85 WHEN 'medium' THEN 70 ELSE 0 END ELSE 0 END)`
const RISKY = sql.raw(Object.keys(RISKY_PORTS).join(','))
const CRIT10 = sql`max(COALESCE(${assets.criticalityScore}, 5), 1) * 10`
// Postgres: (port) ~ '^[0-9]+$' AND (port)::int = ANY(ARRAY[...]). The GLOB pair is the same digits-only test.
const RISKY_PORT = sql`(CAST(${d('port')} AS TEXT) GLOB '[0-9]*' AND CAST(${d('port')} AS TEXT) NOT GLOB '*[^0-9]*' AND CAST(${d('port')} AS INTEGER) IN (${RISKY}))`

export const tierExpr = sql<number>`(CASE
  WHEN ${events.eventType} = 'cti_match' THEN
    -- R12 (an advisory names this program in a vulnerable version): a fix, exploited per the advisory a P2 (lib/alertRank.ts)
    CASE WHEN ${d('rule')} = 'R12' THEN (CASE WHEN json_type(${events.details}, '$.exploited') = 'true' THEN 2 ELSE 3 END)
         WHEN ${d('match_kind')} = 'watchlist' THEN 4 WHEN ${events.severity} IN ('critical', 'high') THEN 1 ELSE 4 END
  WHEN ${KEV} OR ${MALWARE} OR (${events.eventType} = 'os_patch_missing' AND ${num('exploited')} > 0) THEN 2
  WHEN ${events.eventType} = 'cve_detected' AND (${AI_UNLIKELY} OR ${NAME_MALWARE}) THEN 4
  WHEN ${events.eventType} IN ('cve_detected', 'vulnerable_service', 'os_patch_missing', 'exposure', 'security_baseline') THEN 3
  WHEN ${events.eventType} = 'port_opened' AND ${RISKY_PORT} THEN 3
  ELSE 4 END)`

const BASE = sql`(CASE ${events.severity} WHEN 'critical' THEN 85 WHEN 'high' THEN 70 WHEN 'medium' THEN 50 ELSE 30 END)`
const baseScoreExpr = sql`(CASE
  WHEN ${events.eventType} = 'cve_detected' AND ${events.compositeRiskScore} IS NOT NULL THEN
    max(CAST(${events.compositeRiskScore} AS REAL)
      * CASE WHEN (${d('shape')} = 'package' AND COALESCE(CAST(${d('fixable_count')} AS INTEGER), 1) = 0 OR ${AI_UNLIKELY})
                  AND NOT COALESCE(${KEV}, 0) AND NOT ${MALWARE} AND NOT (${NAME_MALWARE} AND NOT ${AI_UNLIKELY}) THEN 0.5 ELSE 1 END,
      CASE WHEN ${MALWARE} THEN 90 ELSE 0 END, ${AI_LIKELY_FLOOR})
  WHEN ${events.eventType} = 'vulnerable_service' AND ${d('max_cvss')} IS NOT NULL THEN
    0.40 * CAST(${d('max_cvss')} AS REAL) * 10 + 0.15 * ${CRIT10} + CASE WHEN ${KEV} THEN 10 ELSE 0 END
  WHEN ${events.eventType} = 'os_patch_missing' THEN
    0.40 * CASE WHEN ${num('exploited')} > 0 OR ${num('critical')} > 0 THEN 9.0 ELSE 7.5 END * 10 + 0.15 * ${CRIT10}
    + CASE WHEN ${num('exploited')} > 0 THEN 10 ELSE 0 END
  ELSE 0.85 * ${BASE} + 0.15 * ${CRIT10} END)`

/** 0-100. Internet-facing adds 15 once, for alert types whose severity does not already include it; a failed fix adds
 *  FIX_FAILED_BUMP (written into the SQL, not bound: D1 allows 100 parameters). */
// Postgres rounded an exact numeric half away from zero. A double such as 21.45 sits a hair below it, and SQLite's
// round(x, 1) works on that binary value (21.4); so the tenths are counted first: round(x * 10) to 6 places, then to a
// whole number (half away from zero), then divide.
export const rankScoreExpr = sql<number>`(round(round(min(100, ${baseScoreExpr}
  + CASE WHEN ${assets.isInternetFacing} AND ${events.eventType} NOT IN ('exposure', 'vulnerable_service', 'port_opened', 'new_device', 'config_change')
         THEN 15 ELSE 0 END
  + CASE WHEN json_type(${events.details}, '$.fix_failed') = 'true' THEN ${sql.raw(String(FIX_FAILED_BUMP))} ELSE 0 END) * 10, 6), 0) / 10.0)`

export const priorityExpr = sql<number>`((5 - ${tierExpr}) * 1000 + ${rankScoreExpr})`

/** The fix-time target that applies (lib/alertRank.ts slaKeyOf). */
export const slaKeyExpr = sql<string>`(CASE ${tierExpr}
  WHEN 1 THEN 'compromise'
  WHEN 2 THEN CASE WHEN ${assets.isInternetFacing} THEN 'kev_exposed' ELSE 'kev' END
  WHEN 4 THEN 'review'
  ELSE ${events.severity} END)`

// The defaults as SQL literals (constants from alertRank.ts, never user input)
const DEFAULT_WHENS = sql.raw(Object.entries(SLA_DEFAULTS).map(([k, h]) => `WHEN '${k}' THEN ${Number(h)}`).join(' '))

/** Hours: the tenant's own target (tenants.sla_policy, kept valid by cleanSlaPolicy) or the default. */
export const slaHoursExpr = sql<number>`COALESCE(
  (SELECT CAST(t.sla_policy->>${slaKeyExpr} AS INTEGER) FROM tenants t WHERE t.tenant_id = ${assets.tenantId}),
  (CASE ${slaKeyExpr} ${DEFAULT_WHENS} END))`

/** The work estimate that applies (lib/alertRank.ts effortKeyOf). */
export const effortKeyExpr = sql<string>`(CASE
  WHEN ${events.eventType} = 'cti_match' THEN
    CASE WHEN ${d('match_kind')} = 'watchlist' THEN 'software' WHEN ${tierExpr} = 1 THEN 'investigate' ELSE 'review' END
  WHEN ${events.eventType} = 'cve_detected' THEN 'package'
  WHEN ${events.eventType} = 'vulnerable_service' THEN 'service'
  WHEN ${events.eventType} = 'os_patch_missing' THEN 'windows_update'
  WHEN ${events.eventType} = 'exposure' THEN 'exposure'
  WHEN ${events.eventType} = 'security_baseline' THEN 'hardening'
  WHEN ${events.eventType} = 'port_opened' AND ${RISKY_PORT} THEN 'exposure'
  ELSE 'review' END)`
const EFFORT_WHENS = sql.raw(Object.entries(EFFORT_HOURS).map(([k, h]) => `WHEN '${k}' THEN ${Number(h)}`).join(' '))
/** Estimated hours of work (lib/alertRank.ts EFFORT_HOURS). */
export const effortHoursExpr = sql<number>`(CASE ${effortKeyExpr} ${EFFORT_WHENS} ELSE 0.25 END)`

/** When the fix-time clock started: first seen, or the last time the alert reopened. */
export const clockStartExpr = sql`COALESCE(${events.reopenedAt}, ${events.firstSeen})`
export const dueAtExpr = sql<string>`strftime('%Y-%m-%dT%H:%M:%fZ', ${clockStartExpr}, '+' || ${slaHoursExpr} || ' hours')`
/** overdue / due_soon (last quarter of the window) / on_track */
export const dueStatusExpr = sql<string>`(CASE
  WHEN ${NOW_ISO} > ${dueAtExpr} THEN 'overdue'
  WHEN ${NOW_ISO} > strftime('%Y-%m-%dT%H:%M:%fZ', ${dueAtExpr}, '-' || (${slaHoursExpr} * 900) || ' seconds') THEN 'due_soon'
  ELSE 'on_track' END)`

// ── Response SLA: time until a person first acts on the alert (lib/alertRank.ts ack_p1..ack_p4, by priority) ──
/** The response target that applies: ack_p1 .. ack_p4 by tier (lib/alertRank.ts ackKeyOf). */
export const ackKeyExpr = sql<string>`('ack_p' || ${tierExpr})`
/** Hours: the tenant's own response target or the default. */
export const ackHoursExpr = sql<number>`COALESCE(
  (SELECT CAST(t.sla_policy->>${ackKeyExpr} AS INTEGER) FROM tenants t WHERE t.tenant_id = ${assets.tenantId}),
  (CASE ${ackKeyExpr} ${DEFAULT_WHENS} END))`
export const ackDueAtExpr = sql<string>`strftime('%Y-%m-%dT%H:%M:%fZ', ${clockStartExpr}, '+' || ${ackHoursExpr} || ' hours')`
/** Acknowledged since the clock started (a response before a reopen does not count for the new clock). */
export const acknowledgedExpr = sql<boolean>`(${events.acknowledgedAt} IS NOT NULL AND ${events.acknowledgedAt} >= ${clockStartExpr})`
/** acknowledged / overdue (no response by the target) / due_soon (last quarter of the window) / on_track */
export const ackStatusExpr = sql<string>`(CASE
  WHEN ${acknowledgedExpr} THEN 'acknowledged'
  WHEN ${NOW_ISO} > ${ackDueAtExpr} THEN 'overdue'
  WHEN ${NOW_ISO} > strftime('%Y-%m-%dT%H:%M:%fZ', ${ackDueAtExpr}, '-' || (${ackHoursExpr} * 900) || ' seconds') THEN 'due_soon'
  ELSE 'on_track' END)`
