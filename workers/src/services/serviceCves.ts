// Vulnerable services seen from the network (step 3, Part 3; rules in lib/serviceIdentity.ts).
// Runs as a queue job after an active scan or a network-agent crawl, never during the upload: each
// device's ports are identified with Recog, NVD lists the CVEs of each product version (cached for a
// day in KV), CISA's exploited list marks the urgent ones, and one alert per device and product is
// raised, refreshed or closed. On a device with an SBOM, a product the SBOM lists at that version
// is left to Grype; the rest (containers, programs installed by hand) is checked here. NVD is asked for at most NVD_PER_JOB product versions per job; the
// devices still waiting go into a follow-up job.
import { and, eq, sql } from 'drizzle-orm'
import type { DB } from '../db/client'
import { MAX_LIKE_PATTERN_BYTES, inJson, rows } from '../db/d1Sql'
import { assets, dependencies, events, sboms } from '../db/schema.d1'
import { identifyServices, inSbom, isBuildStamp, planServices, productKey, sbomNames, serviceFinding, type CveRef, type OpenServiceAlert,
  type SbomPackage, type ServiceFinding } from '../lib/serviceIdentity'
import { cveExploitedSql } from './threatIntel'
import { insertEvents, refreshEvents, resolveEvents, runStatements, type EventRefresh, type NewEvent } from './eventWrites'

const NVD_PER_JOB = 10
const CACHE_SECONDS = 86_400
const NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0'

export interface ServiceCveJob { type: 'service_cves'; assetIds: string[]; scannedPorts?: number[] | null; attempt?: number }
export interface ServiceCveResult { devices: number; created: number; refreshed: number; resolved: number; nvdCalls: number; failed: number; deferred: string[] }

interface NvdCve { cve?: { id?: string; vulnStatus?: string; metrics?: Record<string, { cvssData?: { baseScore?: number } }[]> } }

/** The CVEs NVD lists for one product version (CPE 2.3), from the cache or NVD; null when not
 *  fetched (budget used up, or NVD failed: the device is tried again by a later job or scan). A name
 *  NVD rejects (400/404) has no CVEs to find, and asking again would not change that: none, cached. */
async function cvesFor(cpe: string, kv: KVNamespace, nvdKey: string | undefined,
  budget: { left: number; calls: number; failed: number }): Promise<{ id: string; cvss: number | null }[] | null> {
  const key = `nvd:cpe:${cpe}`
  const cached = await kv.get(key).catch(() => null)
  if (cached) return JSON.parse(cached)
  if (budget.left <= 0) return null
  budget.left--; budget.calls++
  try {
    const res = await fetch(`${NVD}?virtualMatchString=${encodeURIComponent(cpe)}&resultsPerPage=2000`, {
      headers: { ...(nvdKey ? { apiKey: nvdKey } : {}), 'User-Agent': 'UMEagleEye' }, signal: AbortSignal.timeout(20_000),
    })
    if (res.status === 400 || res.status === 404) {
      console.warn(`[service_cves] NVD does not know ${cpe} (${res.status}): no CVEs`)
      await kv.put(key, '[]', { expirationTtl: CACHE_SECONDS }).catch(() => {})
      return []
    }
    if (!res.ok) { console.error(`[service_cves] NVD ${res.status} for ${cpe}`); budget.failed++; return null }
    const data = await res.json() as { vulnerabilities?: NvdCve[] }
    const list = (data.vulnerabilities ?? []).filter((v) => v.cve?.id && v.cve.vulnStatus !== 'Rejected').map((v) => {
      const m = v.cve!.metrics ?? {}
      const score = (m.cvssMetricV31 ?? m.cvssMetricV30 ?? m.cvssMetricV40 ?? m.cvssMetricV2 ?? [])[0]?.cvssData?.baseScore
      return { id: v.cve!.id!, cvss: typeof score === 'number' ? score : null }
    })
    await kv.put(key, JSON.stringify(list), { expirationTtl: CACHE_SECONDS }).catch(() => {})
    return list
  } catch (err) {
    console.error(`[service_cves] NVD lookup failed for ${cpe}:`, err)
    budget.failed++
    return null
  }
}

/**
 * The packages of these assets whose name holds one of `names`, any case: one bound list of names (a case-insensitive
 * substring match each, as ILIKE '%name%' was). D1 refuses a LIKE pattern over 50 bytes (and the statement with it), so a
 * longer name is found as plain text (instr; a _ or % in it is then a literal). CASE evaluates only the branch it picks.
 */
export function packagesNamed(db: DB, assetIds: string[], names: string[]) {
  const like = sql`${dependencies.name} LIKE '%' || j.value || '%' ESCAPE '\\'` // d1-lint-ok: Postgres ILIKE ported (SQLite LIKE folds ASCII case)
  return db.selectDistinct({ assetId: dependencies.assetId, name: dependencies.name, version: dependencies.version })
    .from(dependencies)
    .where(and(inJson(dependencies.assetId, assetIds),
      sql`EXISTS (SELECT 1 FROM json_each(${JSON.stringify(names)}) j WHERE CASE
        WHEN length(CAST('%' || j.value || '%' AS BLOB)) <= ${sql.raw(String(MAX_LIKE_PATTERN_BYTES))} THEN ${like}
        ELSE instr(lower(${dependencies.name}), lower(j.value)) > 0 END)`))
}

export async function runServiceCves(db: DB, kv: KVNamespace, nvdKey: string | undefined, job: ServiceCveJob,
  now = new Date()): Promise<ServiceCveResult> {
  const result: ServiceCveResult = { devices: 0, created: 0, refreshed: 0, resolved: 0, nvdCalls: 0, failed: 0, deferred: [] }
  const ids = [...new Set(job.assetIds)].slice(0, 500)
  if (!ids.length) return result
  const [devices, withSbom, existing] = await Promise.all([
    db.select({ assetId: assets.assetId, osInfo: assets.osInfo, internetFacing: assets.isInternetFacing })
      .from(assets).where(inJson(assets.assetId, ids)),
    db.select({ assetId: sboms.assetId }).from(sboms).where(inJson(sboms.assetId, ids)),
    db.select({ eventId: events.eventId, assetId: events.assetId, status: events.status, details: events.details })
      .from(events).where(and(eq(events.eventType, 'vulnerable_service'), inJson(events.assetId, ids))),
  ])
  const sbomSet = new Set(withSbom.map((r) => r.assetId))
  const checked = job.scannedPorts?.length ? new Set(job.scannedPorts) : null
  const budget = { left: NVD_PER_JOB, calls: 0, failed: 0 }

  // 0) identify; on a device with an SBOM, which of those products its package list already has
  const identifiedOf = new Map(devices.map((d) => {
    const os = (d.osInfo ?? {}) as { services?: unknown; snmp_sysdescr?: string }
    return [d.assetId, identifyServices(os.services, os.snmp_sysdescr)] as const
  }))
  const packagesOf = new Map<string, SbomPackage[]>()
  const names = [...new Set([...identifiedOf].filter(([id]) => sbomSet.has(id)).flatMap(([, list]) => list.flatMap(sbomNames)))]
  if (names.length) {
    for (const r of await packagesNamed(db, [...sbomSet], names)) packagesOf.set(r.assetId, [...(packagesOf.get(r.assetId) ?? []), { name: r.name, version: r.version }])
  }
  const coveredOf = new Map<string, Set<string>>()          // "key@port" the device's SBOM lists

  // 1) fetch the CVEs of every product version (within the NVD budget)
  const perDevice = new Map<string, { identified: ReturnType<typeof identifyServices>; cves: Map<string, CveRef[]> }>()
  const kevNeeded = new Set<string>()
  for (const d of devices) {
    let identified = identifiedOf.get(d.assetId) ?? []
    if (sbomSet.has(d.assetId)) {
      const packages = packagesOf.get(d.assetId) ?? []
      const covered = identified.filter((s) => inSbom(s, packages))
      coveredOf.set(d.assetId, new Set(covered.map((s) => `${productKey(s)}@${s.port}`)))
      identified = identified.filter((s) => !covered.includes(s))
    }
    const cves = new Map<string, CveRef[]>()
    let complete = true
    for (const s of identified) {
      if (!s.cpe || cves.has(s.cpe)) continue
      const list = await cvesFor(s.cpe, kv, nvdKey, budget)
      if (list === null) { complete = false; break }
      cves.set(s.cpe, list)
      for (const c of list) kevNeeded.add(c.id)
    }
    if (!complete) { result.deferred.push(d.assetId); continue }
    perDevice.set(d.assetId, { identified, cves })
  }
  result.nvdCalls = budget.calls
  result.failed = budget.failed
  // exploited in the wild: on CISA KEV, or named exploited by a published MyCERT advisory
  const kev = new Set<string>()
  if (kevNeeded.size) {
    const res = await rows<{ id: string }>(db, sql`
      SELECT v.value AS id FROM json_each(${JSON.stringify([...kevNeeded])}) v
      WHERE ${cveExploitedSql(sql`v.value`)}`)
    for (const r of res) kev.add(r.id)
  }

  // 2) the alerts
  const byAsset = new Map<string, (OpenServiceAlert & { port?: number })[]>()
  for (const e of existing) {
    const dd = (e.details ?? {}) as { key?: string; port?: number }
    if (!dd.key) continue
    const list = byAsset.get(e.assetId) ?? []
    list.push({ eventId: e.eventId, status: e.status, key: dd.key, port: dd.port })
    byAsset.set(e.assetId, list)
  }
  // set-based writes: one statement per few hundred alerts, not one per alert (D1 counts every statement of a batch)
  const create: NewEvent[] = []
  const refresh: EventRefresh[] = []
  const resolve = new Map<string, string[]>()   // reason -> alert ids
  for (const d of devices) {
    const got = perDevice.get(d.assetId)
    if (!got) continue
    result.devices++
    const findings: ServiceFinding[] = []
    for (const s of got.identified) {
      const list = (s.cpe ? got.cves.get(s.cpe) : null) ?? []
      const f = serviceFinding(s, list.map((c) => ({ ...c, kev: kev.has(c.id) })), !!d.internetFacing)
      if (f && sbomSet.has(d.assetId)) f.details.outside_sbom = true
      if (f && !findings.some((x) => x.key === f.key)) findings.push(f)
    }
    const mine = byAsset.get(d.assetId) ?? []
    const portOf = (key: string) => mine.find((m) => m.key === key)?.port
    const plan = planServices(findings, mine, {
      onAlertPort: (key) => {
        const p = portOf(key)
        if (p == null) return null
        if (coveredOf.get(d.assetId)?.has(`${key}@${p}`)) return 'sbom'
        const s = got.identified.find((x) => x.port === p && productKey(x) === key)
        return !s ? null : !s.cpe && s.version && isBuildStamp(s.version, s.seen) ? 'build' : 'no_cve'
      },
      checkedPortsOf: (key) => { const p = portOf(key); return !!checked && p != null && checked.has(p) },
    })
    for (const f of plan.create) {
      create.push({ assetId: d.assetId, eventType: 'vulnerable_service', severity: f.severity, details: f.details, firstSeen: now, lastSeen: now })
    }
    for (const r of plan.refresh) {
      refresh.push({ eventId: r.eventId, severity: r.finding.severity, details: r.finding.details, lastSeen: now, bump: true,
        ...(r.reopen ? { reopen: { note: null } } : {}) })
    }
    for (const r of plan.resolve) resolve.set(r.why, [...(resolve.get(r.why) ?? []), r.eventId])
    result.created += plan.create.length
    result.refreshed += plan.refresh.length
    result.resolved += plan.resolve.length
  }
  await runStatements(db, [
    ...insertEvents(db, create),
    ...refreshEvents(db, refresh, now),
    ...[...resolve].flatMap(([why, ids]) => resolveEvents(db, ids, why, now)),
  ], 200)
  return result
}
