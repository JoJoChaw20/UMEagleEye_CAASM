/**
 * Known-malicious packages on devices (lib/maliciousPackages.ts): raises, reopens and resolves the
 * critical `cti_match` alerts (match_kind 'malicious_package', R8).
 *
 * Runs for one device after its SBOM or its package findings arrive (queue job 'malicious_packages',
 * routes/sbom.ts), and nightly over every device's packages (CTI chain step 'malpkg', services/cti.ts),
 * because OSV adds malicious-package records every day. The nightly run asks OSV about at most
 * NIGHTLY_MAX packages and carries on from there the next night. An alert resolves when its package
 * is no longer on the device; false positives and accepted risks stay closed.
 */
import { sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { NOW_ISO, jsonList, rows as sqlRows, type Decode } from '../db/d1Sql'
import { insertEvents, refreshEvents, runStatements } from './eventWrites'
import {
  MALWARE_CWES, MAL_SOURCE_ADVISORY, MAL_SOURCE_OSV, OSV_BATCH, OSV_ECOSYSTEM, malDetails, malIdsOf, malSeverity, malwareFindingScope, osvQuery,
  recordScope, type MalScope as MalScopeKind, type PackageRow,
} from '../lib/maliciousPackages'

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch'
const NIGHTLY_MAX = 10 * OSV_BATCH        // 10 OSV calls per night
const NIGHTLY_CURSOR = 'malpkg:offset'
const RECORD_TTL = 30 * 24 * 3600
const MAX_RECORDS = 10                     // OSV record lookups per run (one subrequest each)

export type MalScope = { assetId: string; osv?: boolean } | { nightly: true }
export interface MalResult { checked: number; malicious: number; created: number; reopened: number; resolved: number }

const PMS = sql.raw(Object.keys(OSV_ECOSYSTEM).map((p) => `'${p}'`).join(', '))

async function packagesToCheck(db: DB, kv: KVNamespace, scope: MalScope): Promise<PackageRow[]> {
  if ('assetId' in scope) {
    return sqlRows<PackageRow>(db, sql`
      SELECT DISTINCT package_manager AS pm, name, version, purl FROM dependencies
      WHERE asset_id = ${scope.assetId} AND package_manager IN (${PMS})`)
  }
  const offset = Number(await kv.get(NIGHTLY_CURSOR)) || 0
  // NULLS LAST: Postgres sorts a missing purl after the others, and the cursor pages by this order
  const rows = await sqlRows<PackageRow>(db, sql`
    SELECT DISTINCT package_manager AS pm, name, version, purl FROM dependencies
    WHERE package_manager IN (${PMS})
    ORDER BY 1 ASC NULLS LAST, 2 ASC NULLS LAST, 3 ASC NULLS LAST, 4 ASC NULLS LAST LIMIT ${NIGHTLY_MAX} OFFSET ${offset}`)
  await kv.put(NIGHTLY_CURSOR, String(rows.length < NIGHTLY_MAX ? 0 : offset + rows.length))
  return rows
}

/** OSV's MAL- ids for each package (only the ones that have some). A failed batch is logged and skipped. */
async function askOsv(rows: PackageRow[]): Promise<Array<{ p: PackageRow; ids: string[] }>> {
  const asked = rows.map((p) => ({ p, q: osvQuery(p) })).filter((x): x is { p: PackageRow; q: NonNullable<typeof x.q> } => x.q !== null)
  const out: Array<{ p: PackageRow; ids: string[] }> = []
  for (let i = 0; i < asked.length; i += OSV_BATCH) {
    const chunk = asked.slice(i, i + OSV_BATCH)
    try {
      const res = await fetch(OSV_BATCH_URL, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ queries: chunk.map((x) => x.q) }),
      })
      if (!res.ok) throw new Error(`OSV querybatch HTTP ${res.status}`)
      const results = ((await res.json()) as { results?: unknown[] }).results ?? []
      chunk.forEach((x, n) => {
        const ids = malIdsOf(results[n])
        if (ids.length) out.push({ p: x.p, ids })
      })
    } catch (err) {
      console.error('[malpkg] OSV batch failed:', err instanceof Error ? err.message : err)
    }
  }
  return out
}

interface MalRecord { summary: string | null; scope: MalScopeKind }

/** OSV's record: its one-line summary ("Malicious code in @ctrl/tinycolor (npm)") and whether it lists
 *  releases or the whole name (lib/maliciousPackages.ts recordScope), cached. Not looked up (over the
 *  budget, or OSV failed): the whole name, the cautious reading; the next run looks again. */
async function recordOf(kv: KVNamespace, id: string, budget: { left: number }): Promise<MalRecord> {
  const key = `malpkg:record:${id}`
  const cached = await kv.get(key)
  if (cached !== null) {
    try { return JSON.parse(cached) as MalRecord } catch { /* looked up again below */ }
  }
  if (budget.left <= 0) return { summary: null, scope: 'name' }
  budget.left--
  try {
    const res = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`)
    if (!res.ok) return { summary: null, scope: 'name' }
    const body = await res.json() as { summary?: unknown }
    const rec: MalRecord = { summary: String(body.summary ?? '').slice(0, 300) || null, scope: recordScope(body) }
    await kv.put(key, JSON.stringify(rec), { expirationTtl: RECORD_TTL })
    return rec
  } catch {
    return { summary: null, scope: 'name' }
  }
}

export async function checkMaliciousPackages(db: DB, kv: KVNamespace, scope: MalScope): Promise<MalResult> {
  const assetScope = 'assetId' in scope ? sql`a.asset_id = ${scope.assetId}` : sql`true`
  const rows = 'assetId' in scope && scope.osv === false ? [] : await packagesToCheck(db, kv, scope)
  const hits = await askOsv(rows)
  const budget = { left: MAX_RECORDS }

  // OSV hits: every device in scope that has that package version. A release listed by any of its
  // records is critical; a name match only is a review (lib/maliciousPackages.ts recordScope).
  const osvPkgs = []
  for (const h of hits) {
    const records = await Promise.all(h.ids.slice(0, 3).map((id) => recordOf(kv, id, budget)))
    const scope: MalScopeKind = records.some((r) => r.scope === 'version') ? 'version' : 'name'
    osvPkgs.push({ pm: h.p.pm, name: h.p.name, version: h.p.version, severity: malSeverity(scope),
      details: malDetails(h.p, h.ids, MAL_SOURCE_OSV, records.find((r) => r.summary)?.summary ?? null, scope) })
  }
  // One row per device that has the package version; a device named twice is kept once below (OSV first), as DISTINCT ON did.
  const fromOsv = osvPkgs.length ? await sqlRows<{ asset_id: string; severity: string; details: Record<string, unknown> }>(db, sql`
    SELECT d.asset_id AS asset_id, json_extract(x.value, '$.severity') AS severity, json_extract(x.value, '$.details') AS details
    FROM json_each(${JSON.stringify(osvPkgs)}) x
    JOIN dependencies d ON d.package_manager = json_extract(x.value, '$.pm') AND d.name = json_extract(x.value, '$.name')
                       AND d.version = json_extract(x.value, '$.version')
    JOIN assets a ON a.asset_id = d.asset_id
    WHERE ${assetScope}`, { details: 'json' } satisfies Decode<{ details: unknown }>) : []

  // The agent's own findings (Grype) for packages with embedded malicious code: by CWE, or GitHub's malware
  // advisories by their title (they often come without a CWE; lib/maliciousPackages.ts MALWARE_TITLE)
  const malwareCwes = sql`(EXISTS (SELECT 1 FROM json_each(f.cwe_ids) w WHERE w.value IN ${jsonList(MALWARE_CWES)})
    OR lower(substr(ltrim(f.description), 1, 11)) = 'malware in ' OR lower(substr(ltrim(f.description), 1, 18)) = 'malicious code in '
    OR lower(substr(ltrim(f.description), 1, 27)) = 'embedded malicious code in ' OR substr(f.cve_id, 1, 4) = 'MAL-')`
  const advisories = (await sqlRows<{ asset_id: string; pm: string | null; name: string; version: string; ids: string[]; summary: string | null; fixed: number }>(db, sql`
    SELECT f.asset_id AS asset_id, f.package_type AS pm, f.package_name AS name, f.package_version AS version,
           json_group_array(DISTINCT COALESCE(f.advisory_id, f.cve_id)) AS ids, min(f.description) AS summary,
           max(COALESCE(json_array_length(f.fix_versions), 0)) AS fixed
    FROM cve_findings f JOIN assets a ON a.asset_id = f.asset_id
    WHERE f.fixed_at IS NULL AND ${malwareCwes} AND ${assetScope}
    GROUP BY 1, 2, 3, 4`, { ids: 'json' } satisfies Decode<{ ids: unknown }>))
    // array_agg(DISTINCT ...) came sorted
    .map((r) => ({ ...r, ids: [...r.ids].sort() }))
  // An advisory that lists bad releases (it has fixed versions) matched the installed release: critical. One that
  // covers every version of the name (no fix) matches by name only, like an OSV name record: reviewed
  // (lib/maliciousPackages.ts malwareFindingScope; Adobe's own "ngllibmanager" module, 22 Dec 2026).
  const fromAdvisories = advisories.map((r) => {
    const scope = malwareFindingScope(Number(r.fixed) > 0 ? ['fixed'] : [])
    return {
      asset_id: r.asset_id,
      severity: malSeverity(scope),
      details: malDetails({ pm: r.pm, name: r.name, version: r.version, purl: null }, r.ids, MAL_SOURCE_ADVISORY, r.summary?.slice(0, 300) || null, scope),
    }
  })

  // One alert per (asset, package version). When both name it, OSV's details stay, the sources add up, and a release
  // match from either one (a record listing bad releases) makes it a compromise (critical); two name matches stay a review.
  const byPkg = new Map<string, (typeof fromOsv)[number]>()
  for (const r of [...fromOsv, ...fromAdvisories]) {
    const k = `${r.asset_id}|${r.details.indicator_value}`
    const prev = byPkg.get(k)
    if (!prev) { byPkg.set(k, r); continue }
    const strs = (v: unknown) => (Array.isArray(v) ? v.map(String) : [])
    const version = prev.details.match_scope === 'version' || r.details.match_scope === 'version'
    byPkg.set(k, {
      asset_id: r.asset_id,
      severity: version ? malSeverity('version') : prev.severity,
      details: { ...prev.details, match_scope: version ? 'version' : prev.details.match_scope,
        sources: [...new Set([...strs(prev.details.sources), ...strs(r.details.sources)])],
        advisory_ids: [...new Set([...strs(prev.details.advisory_ids), ...strs(r.details.advisory_ids)])] },
    })
  }
  const found = [...byPkg.values()]

  // One alert per (asset, package version): new ones are opened, existing ones refreshed (a resolved one reopens).
  // Read first, then one db.batch: D1 has no data-modifying CTEs, and each write re-checks the status the read saw.
  let created = 0
  let reopened = 0
  if (found.length) {
    const exists = await sqlRows<{ event_id: string; asset_id: string; status: string; iv: string | null; details: Record<string, unknown> }>(db, sql`
      SELECT e.event_id AS event_id, e.asset_id AS asset_id, e.status AS status, e.details->>'indicator_value' AS iv, e.details AS details
      FROM events e
      WHERE e.event_type = 'cti_match' AND e.details->>'match_kind' = 'malicious_package'
        AND e.asset_id IN ${jsonList([...new Set(found.map((r) => r.asset_id))])}`, { details: 'json' } satisfies Decode<{ details: unknown }>)
    const byKey = new Map<string, typeof exists>()
    for (const e of exists) {
      if (e.iv === null) continue
      const key = `${e.asset_id}|${e.iv}`
      byKey.set(key, [...(byKey.get(key) ?? []), e])
    }
    const now = new Date()
    const fresh: typeof found = []
    const again: Array<{ eventId: string; severity: string; details: Record<string, unknown>; resolved: boolean }> = []
    for (const r of found) {
      const have = byKey.get(`${r.asset_id}|${r.details.indicator_value}`)
      if (!have) { fresh.push(r); continue }
      for (const e of have) {
        if (!['open', 'in_progress', 'resolved'].includes(e.status)) continue      // false positives and accepted risks stay closed
        // the stored details gain the new keys (jsonb ||); the sources and ids add up (a run that only reads the agent's
        // findings must not drop the OSV record it found before), and a release match is never downgraded to a name one
        const strs = (v: unknown) => (Array.isArray(v) ? v.map(String) : [])
        const version = e.details.match_scope === 'version' || r.details.match_scope === 'version'
        again.push({ eventId: e.event_id, severity: version ? malSeverity('version') : r.severity, resolved: e.status === 'resolved',
          details: { ...e.details, ...r.details, match_scope: version ? 'version' : r.details.match_scope,
            sources: [...new Set([...strs(e.details.sources), ...strs(r.details.sources)])],
            advisory_ids: [...new Set([...strs(e.details.advisory_ids), ...strs(r.details.advisory_ids)])].slice(0, 10) } })
      }
    }
    await runStatements(db, [
      ...insertEvents(db, fresh.map((r) => ({
        assetId: r.asset_id, eventType: 'cti_match' as const, severity: r.severity, details: r.details, firstSeen: now, lastSeen: now,
      }))),
      ...refreshEvents(db, again.map((a) => ({
        eventId: a.eventId, severity: a.severity, details: a.details, lastSeen: now, bump: false,   // Postgres never touched occurrences here
        ...(a.resolved ? { reopen: { note: 'Reopened: the malicious package is on the device again' } } : {}),
      })), now, ['open', 'in_progress', 'resolved']),
    ])
    created = fresh.length
    reopened = again.filter((a) => a.resolved).length
  }

  // Gone from the device (neither in its SBOM nor in its open findings): resolved
  const gone = await sqlRows<{ event_id: string }>(db, sql`
    UPDATE events SET status = 'resolved', resolved_at = ${NOW_ISO}, updated_at = ${NOW_ISO},
      resolution_note = 'Auto-resolved: the malicious package is no longer on the device'
    FROM assets a
    WHERE a.asset_id = events.asset_id AND ${assetScope}
      AND events.event_type = 'cti_match' AND events.details->>'match_kind' = 'malicious_package' AND events.status IN ('open', 'in_progress')
      AND NOT EXISTS (SELECT 1 FROM dependencies d WHERE d.asset_id = events.asset_id
                      AND d.name = events.details->>'package_name' AND d.version = events.details->>'package_version')
      AND NOT EXISTS (SELECT 1 FROM cve_findings f WHERE f.asset_id = events.asset_id AND f.fixed_at IS NULL
                      AND f.package_name = events.details->>'package_name' AND f.package_version = events.details->>'package_version')
    RETURNING events.event_id AS event_id`)

  return { checked: rows.length, malicious: found.length, created, reopened, resolved: gone.length }
}
