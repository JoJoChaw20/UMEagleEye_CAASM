// services/maliciousPackages.ts on D1. Expected values come from the Postgres SQL of 27cd9d1 (DISTINCT ON over jsonb_to_recordset,
// array_agg, && on text[], the INSERT / UPDATE CTE of the alerts, UPDATE ... FROM ... RETURNING for what is gone).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { cveFindings, dependencies, events } from '../db/schema.d1'
import { checkMaliciousPackages } from './maliciousPackages'

function fakeKv() {
  const m = new Map<string, string>()
  return {
    m,
    get: async (k: string) => m.get(k) ?? null,
    put: async (k: string, v: string) => { m.set(k, v) },
  }
}

/** OSV stand-in: `malicious` names the packages (by name) that have a MAL record; `records` is what the record lookup answers. */
function stubOsv(malicious: Record<string, string>, record: unknown) {
  const real = globalThis.fetch
  const batches: unknown[][] = []
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url)
    if (u.endsWith('/querybatch')) {
      const queries = (JSON.parse(String(init?.body)) as { queries: Array<{ package: { purl?: string; name?: string } }> }).queries
      batches.push(queries)
      const results = queries.map((q) => {
        const name = q.package.name ?? q.package.purl!.replace(/^pkg:[a-z]+\//, '').replace(/@.*$/, '')
        return malicious[name] ? { vulns: [{ id: malicious[name] }, { id: 'GHSA-xxxx' }] } : {}
      })
      return new Response(JSON.stringify({ results }))
    }
    return new Response(JSON.stringify(record))
  }) as typeof fetch
  return { batches, restore: () => { globalThis.fetch = real } }
}

const VERSION_RECORD = { summary: 'Malicious code in evil-pkg (npm)', affected: [{ versions: ['1.0.0'] }] }
const mal = (t: ReturnType<typeof testDb>) => t.db.select().from(events).where(eq(events.eventType, 'cti_match'))

test('malicious package match is idempotent on a second run', async () => {
  const t = testDb()
  const osv = stubOsv({ 'evil-pkg': 'MAL-2024-1' }, VERSION_RECORD)
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const a1 = await seedAsset(d, { tenantId: tenant, hostname: 'a1' })
    const a2 = await seedAsset(d, { tenantId: tenant, hostname: 'a2' })
    for (const asset of [a1, a2]) {
      await d.insert(dependencies).values([
        { assetId: asset, name: 'evil-pkg', version: '1.0.0', packageManager: 'npm', purl: 'pkg:npm/evil-pkg@1.0.0' },
        { assetId: asset, name: 'requests', version: '2.0', packageManager: 'pypi' },
        { assetId: asset, name: 'unknown-manager', version: '1', packageManager: 'rpm' },
        { assetId: asset, name: 'no-manager', version: '1', packageManager: null },
      ])
    }
    const kv = fakeKv()
    const first = await checkMaliciousPackages(d, kv as never, { assetId: a1 })
    assert.deepEqual(first, { checked: 2, malicious: 1, created: 1, reopened: 0, resolved: 0 }, 'only a covered package manager is asked about')
    const [ev] = await mal(t)
    assert.deepEqual([ev!.assetId, ev!.severity, ev!.status, ev!.occurrences], [a1, 'critical', 'open', 1])
    assert.deepEqual(ev!.details, {
      match_scope: 'version', indicator_type: 'software', indicator_value: 'npm:evil-pkg@1.0.0', match_kind: 'malicious_package', rule: 'R8',
      matched_on: 'package', observed: 'pkg:npm/evil-pkg@1.0.0', ecosystem: 'npm', package_name: 'evil-pkg', package_version: '1.0.0',
      advisory_ids: ['MAL-2024-1'], summary: 'Malicious code in evil-pkg (npm)', sources: ['OSV malicious packages (OpenSSF)'],
    })
    // the second run: the same alert, no new one, nothing reopened or resolved; the other device was out of scope
    const second = await checkMaliciousPackages(d, kv as never, { assetId: a1 })
    assert.deepEqual(second, { checked: 2, malicious: 1, created: 0, reopened: 0, resolved: 0 })
    assert.equal((await mal(t)).length, 1)
    assert.equal((await mal(t))[0]!.eventId, ev!.eventId)
    // the nightly run covers every device: the second device gets its alert, the first is refreshed, once each
    const nightly = await checkMaliciousPackages(d, kv as never, { nightly: true })
    assert.deepEqual([nightly.checked, nightly.malicious, nightly.created, nightly.reopened, nightly.resolved], [2, 2, 1, 0, 0])
    assert.equal((await mal(t)).length, 2)
    assert.deepEqual(await checkMaliciousPackages(d, kv as never, { nightly: true }), { checked: 2, malicious: 2, created: 0, reopened: 0, resolved: 0 })
    assert.equal(kv.m.get('malpkg:offset'), '0', 'fewer rows than the nightly budget: the cursor starts over')
    assert.equal((await mal(t)).length, 2, 'still one alert per device')
  } finally { osv.restore(); t.close() }
})

test('a resolved alert reopens when the package is back; one gone from the device resolves; a false positive stays closed', async () => {
  const t = testDb()
  const osv = stubOsv({ 'evil-pkg': 'MAL-2024-1', 'other-evil': 'MAL-2024-2' }, { summary: 'x', affected: [{ versions: ['1.0.0'] }] })
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const asset = await seedAsset(d, { tenantId: tenant, hostname: 'a1' })
    await d.insert(dependencies).values([
      { assetId: asset, name: 'evil-pkg', version: '1.0.0', packageManager: 'npm' },
      { assetId: asset, name: 'other-evil', version: '1.0.0', packageManager: 'npm' },
    ])
    const kv = fakeKv()
    assert.equal((await checkMaliciousPackages(d, kv as never, { assetId: asset })).created, 2)
    const [one, two] = (await mal(t)).sort((a, b) => String((a.details as any).package_name).localeCompare(String((b.details as any).package_name)))
    await d.update(events).set({ status: 'resolved', resolvedAt: new Date(), resolutionNote: 'cleaned' }).where(eq(events.eventId, one!.eventId))
    await d.update(events).set({ status: 'false_positive' }).where(eq(events.eventId, two!.eventId))
    const back = await checkMaliciousPackages(d, kv as never, { assetId: asset })
    assert.deepEqual([back.created, back.reopened, back.resolved], [0, 1, 0])
    const [reopened] = await d.select().from(events).where(eq(events.eventId, one!.eventId))
    assert.deepEqual([reopened!.status, reopened!.occurrences, reopened!.resolvedAt, reopened!.resolutionNote],
      ['open', 1, null, 'Reopened: the malicious package is on the device again'])
    assert.equal((await d.select().from(events).where(eq(events.eventId, two!.eventId)))[0]!.status, 'false_positive')
    // the packages leave the device: the open alert resolves (the false positive is not open: untouched)
    await d.delete(dependencies).where(eq(dependencies.assetId, asset))
    const gone = await checkMaliciousPackages(d, kv as never, { assetId: asset })
    assert.deepEqual([gone.checked, gone.malicious, gone.created, gone.reopened, gone.resolved], [0, 0, 0, 0, 1])
    const [closed] = await d.select().from(events).where(eq(events.eventId, one!.eventId))
    assert.deepEqual([closed!.status, closed!.resolutionNote], ['resolved', 'Auto-resolved: the malicious package is no longer on the device'])
    assert.ok(closed!.resolvedAt instanceof Date)
    assert.equal((await d.select().from(events).where(eq(events.eventId, two!.eventId)))[0]!.status, 'false_positive')
  } finally { osv.restore(); t.close() }
})

test('the agent\'s own findings with a malware weakness raise the alert (CWE list, ids sorted), and OSV is not asked when osv is false', async () => {
  const t = testDb()
  const osv = stubOsv({}, {})
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const asset = await seedAsset(d, { tenantId: tenant, hostname: 'a1' })
    const other = await seedAsset(d, { tenantId: tenant, hostname: 'a2' })
    const [alert] = await d.insert(events).values({ assetId: asset, eventType: 'cve_detected', severity: 'high', details: {} }).returning()
    const finding = (over: Partial<typeof cveFindings.$inferInsert>) => d.insert(cveFindings).values({
      eventId: alert!.eventId, assetId: asset, cveId: 'GHSA-1', packageType: 'npm', packageName: 'bad-grype', packageVersion: '3.1.0', severity: 'high', ...over,
    })
    // advisories that list bad releases (fixed versions): the installed release is one of them, critical
    await finding({ cveId: 'CVE-1', advisoryId: 'GHSA-b', cweIds: ['CWE-506'], description: 'second', fixVersions: ['3.1.1'] })
    await finding({ cveId: 'CVE-2', advisoryId: 'GHSA-a', cweIds: ['CWE-79', 'CWE-912'], description: 'first' })
    await finding({ cveId: 'CVE-3', advisoryId: null, cweIds: ['CWE-506'], description: 'third' })                      // no advisory id: the CVE id
    await finding({ cveId: 'CVE-4', packageName: 'fine', cweIds: ['CWE-79'] })                                          // not a malware weakness
    await finding({ cveId: 'CVE-5', packageName: 'fixed', cweIds: ['CWE-506'], fixedAt: new Date() })                   // fixed: not present
    await d.insert(cveFindings).values({ eventId: alert!.eventId, assetId: other, cveId: 'CVE-6', packageName: 'bad-grype', packageVersion: '3.1.0', severity: 'high', cweIds: ['CWE-506'] })
    const kv = fakeKv()
    const r = await checkMaliciousPackages(d, kv as never, { assetId: asset, osv: false })
    assert.deepEqual(r, { checked: 0, malicious: 1, created: 1, reopened: 0, resolved: 0 })
    assert.equal(osv.batches.length, 0)
    const [ev] = await mal(t)
    assert.equal(ev!.assetId, asset)
    assert.equal(ev!.severity, 'critical')
    const det = ev!.details as Record<string, any>
    assert.deepEqual([det.advisory_ids, det.sources, det.indicator_value, det.summary, det.match_scope],
      [['CVE-3', 'GHSA-a', 'GHSA-b'], ['Advisory: embedded malicious code'], 'npm:bad-grype@3.1.0', 'first', 'version'], 'ids sorted as array_agg(DISTINCT) gave them; the least description')
    // the finding is fixed: gone from the device
    await d.update(cveFindings).set({ fixedAt: new Date() }).where(eq(cveFindings.assetId, asset))
    assert.equal((await checkMaliciousPackages(d, kv as never, { assetId: asset, osv: false })).resolved, 1)
  } finally { osv.restore(); t.close() }
})

test('a GitHub malware advisory known only by its title joins the OSV match; both cover every version, so it stays a review (Adobe\'s own ngllibmanager, 22 Dec 2026)', async () => {
  const t = testDb()
  // the OSV record covers every version of the name: alone it would be a medium review
  const osv = stubOsv({ ngllibmanager: 'MAL-2022-4848' }, { summary: 'Malicious code in ngllibmanager (npm)', affected: [{ ranges: [{ events: [{ introduced: '0' }] }] }] })
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const asset = await seedAsset(d, { tenantId: tenant, hostname: 'laptop' })
    await d.insert(dependencies).values({ assetId: asset, name: 'ngllibmanager', version: '1.26.0', packageManager: 'npm', purl: 'pkg:npm/ngllibmanager@1.26.0' })
    const kv = fakeKv()
    await checkMaliciousPackages(d, kv as never, { assetId: asset })
    const [alone] = await mal(t)
    assert.equal(alone!.severity, 'medium', 'name-only match: review')
    // Grype's finding: GitHub's malware advisory, titled, with no CWE
    const [pkgAlert] = await d.insert(events).values({ assetId: asset, eventType: 'cve_detected', severity: 'critical', details: {} }).returning()
    await d.insert(cveFindings).values({ eventId: pkgAlert!.eventId, assetId: asset, cveId: 'GHSA-qrq6-47g6-mmq7', packageType: 'npm',
      packageName: 'ngllibmanager', packageVersion: '1.26.0', severity: 'critical', cweIds: [], description: 'Malware in ngllibmanager' })
    const r = await checkMaliciousPackages(d, kv as never, { assetId: asset })
    assert.deepEqual([r.malicious, r.created], [1, 0], 'still one alert: the same package version')
    const [ev] = await mal(t)
    assert.equal(ev!.eventId, alone!.eventId)
    assert.equal(ev!.severity, 'medium', 'the advisory has no fixed version: every version of the name, a name match')
    const det = ev!.details as Record<string, any>
    assert.deepEqual([det.match_scope, det.sources, det.advisory_ids],
      ['name', ['OSV malicious packages (OpenSSF)', 'Advisory: embedded malicious code'], ['MAL-2022-4848', 'GHSA-qrq6-47g6-mmq7']])
    // the job after the next CVE upload reads only the agent's findings (osv false): nothing found before is dropped
    await checkMaliciousPackages(d, kv as never, { assetId: asset, osv: false })
    const after = (await mal(t))[0]!
    assert.equal(after.severity, 'medium')
    assert.deepEqual([(after.details as any).sources, (after.details as any).advisory_ids],
      [['OSV malicious packages (OpenSSF)', 'Advisory: embedded malicious code'], ['MAL-2022-4848', 'GHSA-qrq6-47g6-mmq7']])
  } finally { osv.restore(); t.close() }
})

test('the nightly run asks about packages in Postgres order (NULL purl last), and pages with the cursor', async () => {
  const t = testDb()
  const osv = stubOsv({}, {})
  try {
    const d = t.db
    const tenant = await seedTenant(d)
    const asset = await seedAsset(d, { tenantId: tenant, hostname: 'a1' })
    await d.insert(dependencies).values([
      { assetId: asset, name: 'b', version: '1', packageManager: 'npm', purl: null },
      { assetId: asset, name: 'b', version: '1', packageManager: 'npm', purl: 'pkg:npm/b@1' },
      { assetId: asset, name: 'a', version: '2', packageManager: 'pypi' },
      { assetId: asset, name: 'a', version: '1', packageManager: 'npm' },
    ])
    const kv = fakeKv()
    await checkMaliciousPackages(d, kv as never, { nightly: true })
    const asked = (osv.batches[0] as Array<{ package: { name?: string; purl?: string }; version?: string }>).map((q) => q.package.purl ?? `${q.package.name}@${q.version}`)
    assert.deepEqual(asked, ['a@1', 'pkg:npm/b@1', 'b@1', 'a@2'], 'npm a@1, npm b (the purl row before the NULL one), then pypi')
  } finally { osv.restore(); t.close() }
})
