/**
 * Database side of the per-package SBOM alerts (lib/packageAlerts.ts): load what an asset
 * has, write a plan, and recompute alerts after threat intelligence or criticality change.
 * Used by the CVE ingest (routes/sbom.ts), threat-intel refresh (services/threatIntel.ts),
 * alert-score refresh (services/alertScores.ts) and scripts/db/convert-package-alerts.mjs.
 */
import { and, eq, sql, type SQL } from 'drizzle-orm'
import type { DB } from '../db/client'
import { inJson, jsonChunks, jsonList, jx, rawStatement, rows, type Decode } from '../db/d1Sql'
import { advisories, cveFindings, events } from '../db/schema.d1'
import type { Severity } from '../lib/riskScore'
import { storedTriage } from '../lib/aiTriage'
import { storedAdvisories } from '../lib/advisoryProducts'
import { hostFacts, type HostFacts } from '../lib/packageTriage'
import { sameJson } from '../lib/rescore'
import {
  findingKey, isPackageAlert, planPackageAlerts, summarisePackage,
  type AlertStatus, type ExistingAlert, type Finding, type PackagePlan,
} from '../lib/packageAlerts'

// Statements per db.batch. Every statement of a batch counts toward D1's 1000 queries per invocation, so rows are written
// set-based: each statement carries hundreds of rows as one JSON parameter (jsonChunks), not a parameter per cell.
export const WRITE_BATCH = 300

const LIVE_ADVISORY = sql`adv.status IN ('open', 'acknowledged', 'in_progress')`

/** Every cve_detected alert of an asset, with what the planner needs. One query. */
export async function loadAlerts(db: DB, assetId: string): Promise<ExistingAlert[]> {
  const res = await rows<Record<string, unknown>>(db, sql`
    SELECT e.event_id, e.status, e.severity, e.details, e.first_seen, e.assigned_to, e.resolution_note,
           EXISTS (SELECT 1 FROM advisories adv WHERE adv.event_id = e.event_id AND ${LIVE_ADVISORY}) AS live_advisory,
           (SELECT json_group_array(DISTINCT f.cve_id) FROM cve_findings f WHERE f.event_id = e.event_id) AS cves
    FROM events e WHERE e.asset_id = ${assetId} AND e.event_type = 'cve_detected'`,
    { details: 'json', live_advisory: 'bool', cves: 'json' })
  return res.map((r) => {
    const details = (r['details'] ?? {}) as Record<string, unknown>
    const cves = [...((r['cves'] as string[] | null) ?? [])].sort()   // array_agg(DISTINCT) came back sorted
    return {
      eventId: r['event_id'] as string, status: r['status'] as AlertStatus, severity: r['severity'] as Severity,
      details, firstSeen: new Date(r['first_seen'] as string), assignedTo: (r['assigned_to'] as string | null) ?? null,
      hasLiveAdvisory: r['live_advisory'] === true,
      knownCves: isPackageAlert(details) ? cves : [String(details['cve_id'] ?? '')].filter(Boolean),
      resolutionNote: (r['resolution_note'] as string | null) ?? null,
    }
  })
}

// What a raw finding row decodes to (booleans are 0/1 and the arrays are JSON text in SQLite)
const FINDING_DECODE = { kev: 'bool', has_cti_match: 'bool', dismissed: 'bool', fix_versions: 'json', cwe_ids: 'json', ti_event_titles: 'json' } as const

const rowToFinding = (r: Record<string, unknown>): Finding => ({
  cveId: r['cve_id'] as string, advisoryId: (r['advisory_id'] as string | null) ?? null,
  packageType: (r['package_type'] as string | null) ?? null, packageName: r['package_name'] as string,
  sourceName: (r['source_name'] as string | null) ?? null,
  packageVersion: (r['package_version'] as string) ?? '', severity: r['severity'] as Severity,
  cvss: Number(r['cvss'] ?? 0), epss: r['epss'] == null ? null : Number(r['epss']),
  fixVersions: (r['fix_versions'] as string[] | null) ?? [], cweIds: (r['cwe_ids'] as string[] | null) ?? [],
  description: (r['description'] as string | null) ?? '', kev: r['kev'] === true, hasCtiMatch: r['has_cti_match'] === true,
  tiEventTitles: (r['ti_event_titles'] as string[] | null) ?? [], dismissed: r['dismissed'] === true,
})

/** An asset's findings that are present now (not fixed). One query. */
export async function loadPresentFindings(db: DB, assetId: string): Promise<Finding[]> {
  const res = await rows<Record<string, unknown>>(db, sql`
    SELECT cve_id, advisory_id, package_type, package_name, source_name, package_version, severity, cvss, epss,
           fix_versions, cwe_ids, description, kev, has_cti_match, ti_event_titles, dismissed
    FROM cve_findings WHERE asset_id = ${assetId} AND fixed_at IS NULL`, FINDING_DECODE as Decode<Record<string, unknown>>)
  return res.map(rowToFinding)
}

/**
 * The statements that carry out a plan for one asset, in an order the foreign keys accept:
 * alerts, advisory moves and folded rows, findings (upsert), findings no longer present,
 * then resolved alerts and their advisories. `findings` are the ones the plan was made from.
 * Every present finding gets last_seen = now; any other present one is then marked fixed. With
 * `rescan: false` (a re-plan after threat intel changed, no scan) last_seen stays and nothing is marked fixed.
 */
export function planStatements(db: DB, assetId: string, plan: PackagePlan, findings: Finding[], now: Date,
                               opts: { rescan?: boolean } = {}): unknown[] {
  const rescan = opts.rescan ?? true
  const stmts: unknown[] = []
  const nowIso = now.toISOString()
  // new alerts: one INSERT ... SELECT per chunk (the AFTER INSERT triggers still fire per row)
  const created = plan.alerts.filter((a) => a.isNew).map((a) => ({
    eventId: a.eventId, severity: a.severity, score: String(a.score), details: JSON.stringify(a.details),
  }))
  for (const chunk of jsonChunks(created)) {
    stmts.push(rawStatement(db, sql`
      INSERT INTO events (event_id, asset_id, event_type, severity, composite_risk_score, details, first_seen, last_seen)
      SELECT ${jx('eventId')}, ${assetId}, 'cve_detected', ${jx('severity')}, ${jx('score')}, ${jx('details')}, ${nowIso}, ${nowIso}
      FROM json_each(${chunk}) j`))
  }
  // existing alerts: one UPDATE ... FROM per chunk; a reopened one also takes its new status and note (as the per-alert set did)
  const updated = plan.alerts.filter((a) => !a.isNew).map((a) => ({
    eventId: a.eventId, severity: a.severity, score: String(a.score), details: JSON.stringify(a.details),
    reopen: a.status ? 1 : 0, status: a.status ?? null, note: a.status ? a.note ?? null : null,
  }))
  for (const chunk of jsonChunks(updated)) {
    stmts.push(rawStatement(db, sql`
      WITH j AS MATERIALIZED (SELECT ${jx('eventId')} AS id, ${jx('severity')} AS severity, ${jx('score')} AS score, ${jx('details')} AS details,
                   ${jx('reopen')} AS reopen, ${jx('status')} AS status, ${jx('note')} AS note FROM json_each(${chunk}) j)
      UPDATE events SET severity = j.severity, composite_risk_score = j.score, details = j.details,
        last_seen = ${nowIso}, occurrences = events.occurrences + 1, updated_at = ${nowIso},
        status = CASE WHEN j.reopen = 1 THEN j.status ELSE events.status END,
        resolved_at = CASE WHEN j.reopen = 1 THEN NULL ELSE events.resolved_at END,
        resolved_by = CASE WHEN j.reopen = 1 THEN NULL ELSE events.resolved_by END,
        resolution_note = CASE WHEN j.reopen = 1 THEN j.note ELSE events.resolution_note END
      FROM j
      WHERE events.event_id = j.id`))
  }
  const moves = plan.merge.filter((x) => x.moveAdvisory).map((m) => ({ from: m.from, into: m.into }))
  for (const chunk of jsonChunks(moves)) {
    stmts.push(rawStatement(db, sql`
      WITH j AS MATERIALIZED (SELECT ${jx('from')} AS from_id, ${jx('into')} AS into_id FROM json_each(${chunk}) j)
      UPDATE advisories SET event_id = j.into_id
      FROM j
      WHERE advisories.event_id = j.from_id AND ${inJson(advisories.status, ['open', 'acknowledged', 'in_progress'])}`))
  }
  const folded = plan.merge.map((m) => m.from)
  for (let i = 0; i < folded.length; i += 500) stmts.push(db.delete(events).where(inJson(events.eventId, folded.slice(i, i + 500))))

  const rows = findings.flatMap((f) => {
    const key = findingKey(f)
    // null: the finding is kept without an alert (nothing to do yet)
    return plan.owner.has(key) ? [{
      eventId: plan.owner.get(key) ?? null, cveId: f.cveId.slice(0, 40), advisoryId: f.advisoryId, packageType: f.packageType,
      packageName: f.packageName.slice(0, 255), sourceName: f.sourceName ? f.sourceName.slice(0, 255) : null,
      packageVersion: f.packageVersion.slice(0, 100), severity: f.severity,
      cvss: String(f.cvss), epss: f.epss == null ? null : String(f.epss), hasEpss: f.epss == null ? 0 : 1,
      fixVersions: JSON.stringify(f.fixVersions), cweIds: JSON.stringify(f.cweIds),
      description: f.description.slice(0, 500), kev: f.kev ? 1 : 0, hasCtiMatch: f.hasCtiMatch ? 1 : 0, tiEventTitles: JSON.stringify(f.tiEventTitles),
      dismissed: f.dismissed || plan.dismiss.has(findingKey(f)) ? 1 : 0,
    }] : []
  })
  for (const chunk of jsonChunks(rows)) {
    stmts.push(rawStatement(db, sql`
      INSERT INTO cve_findings (event_id, asset_id, cve_id, advisory_id, package_type, package_name, source_name, package_version, severity, cvss, epss,
        epss_checked_at, fix_versions, cwe_ids, description, kev, has_cti_match, ti_event_titles, dismissed, first_seen, last_seen)
      SELECT ${jx('eventId')}, ${assetId}, ${jx('cveId')}, ${jx('advisoryId')}, ${jx('packageType')}, ${jx('packageName')}, ${jx('sourceName')}, ${jx('packageVersion')},
             ${jx('severity')}, ${jx('cvss')}, ${jx('epss')}, CASE WHEN ${jx('hasEpss')} = 1 THEN ${nowIso} END, ${jx('fixVersions')}, ${jx('cweIds')},
             ${jx('description')}, ${jx('kev')}, ${jx('hasCtiMatch')}, ${jx('tiEventTitles')}, ${jx('dismissed')}, ${nowIso}, ${nowIso}
      FROM json_each(${chunk}) j WHERE true
      ON CONFLICT (asset_id, cve_id, package_name, package_version) DO UPDATE SET
        event_id = excluded.event_id, advisory_id = excluded.advisory_id, package_type = excluded.package_type, severity = excluded.severity,
        source_name = COALESCE(excluded.source_name, cve_findings.source_name),
        -- an upload without an EPSS value (lookups are capped) keeps the one the nightly refresh found
        cvss = excluded.cvss, epss = COALESCE(excluded.epss, cve_findings.epss),
        epss_checked_at = COALESCE(excluded.epss_checked_at, cve_findings.epss_checked_at),
        fix_versions = excluded.fix_versions, cwe_ids = excluded.cwe_ids, description = excluded.description,
        kev = excluded.kev, has_cti_match = excluded.has_cti_match, ti_event_titles = excluded.ti_event_titles,
        -- a dismissal is kept; a CVE that comes back after a fix is present again
        dismissed = cve_findings.dismissed OR excluded.dismissed,
        last_seen = ${rescan ? sql`excluded.last_seen` : sql`cve_findings.last_seen`}, fixed_at = NULL`))
  }
  if (rescan) {
    stmts.push(db.update(cveFindings).set({ fixedAt: now })
      .where(and(eq(cveFindings.assetId, assetId), sql`${cveFindings.fixedAt} IS NULL`, sql`${cveFindings.lastSeen} < ${now.toISOString()}`)))
  }

  const notes = new Map<string, string[]>()
  for (const r of plan.resolve) notes.set(r.note, [...(notes.get(r.note) ?? []), r.eventId])
  for (const [note, ids] of notes) {
    stmts.push(db.update(events).set({ status: 'resolved', resolvedAt: now, updatedAt: now, resolutionNote: note })
      .where(and(inJson(events.eventId, ids), inJson(events.status, ['open', 'in_progress']))))
    // the scanner confirmed the fix: the alert's advisory is resolved too
    stmts.push(db.update(advisories).set({ status: 'resolved', resolvedAt: now })
      .where(and(inJson(advisories.eventId, ids), inJson(advisories.status, ['open', 'acknowledged', 'in_progress']))))
  }
  return stmts
}

/** An asset's criticality, its tenant's no-fix switch and the inventory facts the package knowledge rules read
 *  (lib/packageTriage.ts; only those fields, not the whole inventory), for the planner. One query. */
export async function planSettings(db: DB, assetId: string): Promise<{ criticality: number; noFixAlerts: boolean; host: HostFacts | null }> {
  const [r] = await rows<Record<string, unknown>>(db, sql`
    SELECT a.criticality_score AS crit, COALESCE(tn.no_fix_alerts, 0) AS no_fix, a.endpoint_inventory IS NOT NULL AS has_inv,
      json_extract(a.endpoint_inventory, '$.platform') AS platform,
      json_extract(a.endpoint_inventory, '$.hardware.form_factor') AS form_factor,
      json_extract(a.endpoint_inventory, '$.hardware.manufacturer') AS manufacturer,
      json_extract(a.endpoint_inventory, '$.hardware.model') AS model,
      json_extract(a.endpoint_inventory, '$.os.build') AS os_build,
      json_extract(a.endpoint_inventory, '$.network.listening') AS listening
    FROM assets a LEFT JOIN tenants tn ON tn.tenant_id = a.tenant_id WHERE a.asset_id = ${assetId}`)
  let listening: unknown = null
  try { listening = typeof r?.['listening'] === 'string' ? JSON.parse(r['listening']) : null } catch { listening = null }
  const host = Number(r?.['has_inv'] ?? 0) === 1
    ? hostFacts({ platform: r!['platform'], formFactor: r!['form_factor'], manufacturer: r!['manufacturer'], model: r!['model'], osBuild: r!['os_build'], listening })
    : null
  return { criticality: Number(r?.['crit'] ?? 5) || 5, noFixAlerts: Number(r?.['no_fix'] ?? 0) === 1, host }
}

/**
 * Plan the package alerts of these assets again from what is stored, without a scan: after threat
 * intel made a CVE exploited or named it (a finding without an alert gets one), or after a tenant
 * changed its no-fix switch. last_seen stays and nothing is marked fixed. Returns how many alerts
 * were created, reopened or resolved.
 */
export async function replanAssets(db: DB, assetIds: string[]): Promise<number> {
  let changed = 0
  for (const assetId of [...new Set(assetIds)]) {
    const [existing, findings, settings] = await Promise.all([loadAlerts(db, assetId), loadPresentFindings(db, assetId), planSettings(db, assetId)])
    if (findings.length === 0 && existing.length === 0) continue
    const plan = planPackageAlerts({ findings, existing, criticality: settings.criticality, noFixAlerts: settings.noFixAlerts,
                                     host: settings.host, newId: () => crypto.randomUUID() })
    changed += plan.alerts.filter((a) => a.isNew || a.status).length + plan.resolve.length
    await runBatches(db, planStatements(db, assetId, plan, findings, new Date(), { rescan: false }))
  }
  return changed
}

/** Run statements in db.batch chunks (each chunk is one subrequest and one transaction). */
export async function runBatches(db: DB, stmts: unknown[]): Promise<void> {
  for (let i = 0; i < stmts.length; i += WRITE_BATCH) {
    await db.batch(stmts.slice(i, i + WRITE_BATCH) as [unknown, ...unknown[]] as Parameters<typeof db.batch>[0])
  }
}

/** Which open package alerts to recompute. */
export type RecomputeScope = { tenantId: string } | { assetIds: string[] } | { eventIds: string[] }

function scopeSql(scope: RecomputeScope): SQL | null {
  if ('tenantId' in scope) return sql`a.tenant_id = ${scope.tenantId}`
  if ('assetIds' in scope) return scope.assetIds.length ? sql`e.asset_id IN ${jsonList(scope.assetIds)}` : null
  return scope.eventIds.length ? sql`e.event_id IN ${jsonList(scope.eventIds)}` : null
}

/**
 * Recompute open package alerts from their present, not-dismissed findings with the asset's
 * current criticality: after threat intel changed a finding's KEV / match flags, or a rescore
 * changed criticality. Writes only alerts whose severity, score or summary moved. Returns how
 * many changed. Queries: 1 read + 1 write per few hundred changed alerts.
 */
export async function recomputePackageAlerts(db: DB, scope: RecomputeScope): Promise<number> {
  const where = scopeSql(scope)
  if (!where) return 0
  const res = await rows<Record<string, unknown>>(db, sql`
    SELECT e.event_id, e.severity AS alert_severity, e.composite_risk_score AS stored_score, e.details AS alert_details,
           a.criticality_score AS crit, f.cve_id, f.advisory_id, f.package_type, f.package_name, f.source_name, f.package_version,
           f.severity AS severity, f.cvss, f.epss, f.fix_versions, f.cwe_ids,
           substr(f.description, 1, 120) AS description,            -- a malware advisory is known by its title
           f.kev, f.has_cti_match,
           f.ti_event_titles, f.dismissed
    FROM events e
    JOIN assets a ON a.asset_id = e.asset_id
    JOIN cve_findings f ON f.event_id = e.event_id AND f.fixed_at IS NULL AND NOT f.dismissed
    WHERE e.event_type = 'cve_detected' AND e.status IN ('open', 'in_progress') AND ${where}`,
    { ...FINDING_DECODE, alert_details: 'json' } as Decode<Record<string, unknown>>)
  const byEvent = new Map<string, { rows: Record<string, unknown>[] }>()
  for (const r of res) {
    const id = r['event_id'] as string
    const g = byEvent.get(id) ?? { rows: [] as Record<string, unknown>[] }
    g.rows.push(r)
    byEvent.set(id, g)
  }
  const changed: { eventId: string; severity: string; score: string; details: string }[] = []
  for (const [eventId, { rows }] of byEvent) {
    const head = rows[0]!
    const s = summarisePackage(rows.map(rowToFinding), Number(head['crit'] ?? 5))
    const ai = storedTriage((head['alert_details'] ?? {}) as Record<string, unknown>)
    if (ai) s.details.ai_triage = ai                          // the offline AI verdict stays
    const carried = storedAdvisories((head['alert_details'] ?? {}) as Record<string, unknown>)
    if (carried) s.details.advisories = carried               // and the advisories R12 folded in (services/advisoryProducts.ts)
    const storedScore = head['stored_score'] == null ? null : Number(head['stored_score'])
    if (s.severity === head['alert_severity'] && storedScore !== null && Math.abs(storedScore - s.score) < 0.005
      && sameJson(s.details, head['alert_details'])) continue
    changed.push({ eventId, severity: s.severity, score: String(s.score), details: JSON.stringify(s.details) })
  }
  const stamp = new Date().toISOString()
  // one UPDATE ... FROM per few hundred alerts, not one per alert (D1 counts every statement)
  const stmts = jsonChunks(changed).map((chunk) => rawStatement(db, sql`
    WITH j AS MATERIALIZED (SELECT ${jx('eventId')} AS id, ${jx('severity')} AS severity, ${jx('score')} AS score, ${jx('details')} AS details FROM json_each(${chunk}) j)
    UPDATE events SET severity = j.severity, composite_risk_score = j.score, details = j.details, updated_at = ${stamp}
    FROM j
    WHERE events.event_id = j.id`))
  await runBatches(db, stmts)
  return changed.length
}
