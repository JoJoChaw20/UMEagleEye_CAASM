// services/packageAlerts.ts and services/alertScores.ts on D1. Postgres originals: 1d84635 (array_agg, ::float, ::uuid lists,
// 500-row findings inserts at ~21 parameters a row).
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { advisories, assets, cveFindings, events } from '../db/schema.d1'
import { findingKey, planPackageAlerts, type Finding } from '../lib/packageAlerts'
import { loadAlerts, loadPresentFindings, planSettings, planStatements, recomputePackageAlerts, replanAssets, runBatches } from './packageAlerts'
import { refreshCveAlertScores } from './alertScores'

const finding = (cveId: string, over: Partial<Finding> = {}): Finding => ({
  cveId, advisoryId: null, packageType: 'deb', packageName: 'openssl', packageVersion: '1.0', severity: 'high', cvss: 7.5, epss: 0.25,
  fixVersions: ['1.1'], cweIds: ['CWE-79'], description: 'd', kev: false, hasCtiMatch: false, tiEventTitles: [], dismissed: false, ...over,
})

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const assetId = await seedAsset(t.db, { tenantId, hostname: 'a', criticalityScore: 5 })
  return { t, tenantId, assetId }
}
type T = ReturnType<typeof testDb>
/** What routes/sbom.ts does for one upload: load, plan, write. */
async function ingest(t: T, assetId: string, findings: Finding[], criticality = 5, now = new Date()) {
  const existing = await loadAlerts(t.db, assetId)
  const plan = planPackageAlerts({ findings, existing, criticality, newId: () => crypto.randomUUID() })
  const stmts = planStatements(t.db, assetId, plan, findings, now)
  await runBatches(t.db, stmts)
  return { plan, stmts }
}
const eventsOf = (t: T, assetId: string) => t.db.select().from(events).where(eq(events.assetId, assetId))
const findingsOf = (t: T, assetId: string) => t.db.select().from(cveFindings).where(eq(cveFindings.assetId, assetId))

test('an upload writes the package alert and its findings; the next one upserts, fixes what left, and reopens what came back', async () => {
  const { t, assetId } = await world()
  try {
    const t1 = new Date(Date.now() - 3600_000)
    const { plan } = await ingest(t, assetId, [finding('CVE-1'), finding('CVE-2', { packageVersion: '2.0', kev: true, epss: null, cvss: 9.1 })], 5, t1)
    assert.equal(plan.alerts.length, 1)
    const [ev] = await eventsOf(t, assetId)
    assert.equal(ev!.eventType, 'cve_detected')
    assert.equal(ev!.severity, 'high')
    assert.equal(typeof ev!.compositeRiskScore, 'string', 'numeric reads back as a string, as on Neon')
    assert.match(ev!.compositeRiskScore!, /^\d+\.\d{2}$/)
    assert.equal((ev!.details as { cve_count: number }).cve_count, 2)
    assert.equal(ev!.firstSeen.getTime(), t1.getTime())
    let fs = await findingsOf(t, assetId)
    assert.equal(fs.length, 2)
    const f2 = fs.find((f) => f.cveId === 'CVE-2')!
    assert.deepEqual([f2.kev, f2.hasCtiMatch, f2.dismissed, f2.epss, f2.fixedAt, f2.epssCheckedAt, f2.cvss], [true, false, false, null, null, null, '9.1'])
    assert.deepEqual(fs.find((f) => f.cveId === 'CVE-1')!.fixVersions, ['1.1'])

    // loaders: present findings and alerts, with the JS types the planner expects
    const stored = await loadPresentFindings(t.db, assetId)
    assert.equal(stored.length, 2)
    const s1 = stored.find((f) => f.cveId === 'CVE-1')!
    assert.deepEqual([s1.cvss, s1.epss, s1.kev, s1.hasCtiMatch, s1.dismissed, s1.fixVersions, s1.cweIds, s1.tiEventTitles, s1.packageType, s1.packageVersion],
      [7.5, 0.25, false, false, false, ['1.1'], ['CWE-79'], [], 'deb', '1.0'])
    assert.equal(stored.find((f) => f.cveId === 'CVE-2')!.epss, null)
    assert.equal(stored.find((f) => f.cveId === 'CVE-2')!.kev, true)
    const alerts = await loadAlerts(t.db, assetId)
    assert.equal(alerts.length, 1)
    assert.deepEqual(alerts[0]!.knownCves, ['CVE-1', 'CVE-2'])
    assert.equal(alerts[0]!.hasLiveAdvisory, false)
    assert.equal(alerts[0]!.status, 'open')
    assert.ok(alerts[0]!.firstSeen instanceof Date)
    assert.equal((alerts[0]!.details as { shape: string }).shape, 'package')

    // a dismissal and an EPSS value survive an upload; CVE-2 is gone from this one
    await t.db.update(cveFindings).set({ dismissed: true, epss: '0.50000', epssCheckedAt: t1 }).where(eq(cveFindings.cveId, 'CVE-1'))
    const t2 = new Date()
    await ingest(t, assetId, [finding('CVE-1', { epss: null }), finding('CVE-3', { packageVersion: '3.0' })], 5, t2)
    fs = await findingsOf(t, assetId)
    const by = new Map(fs.map((f) => [f.cveId, f]))
    assert.equal(by.get('CVE-1')!.dismissed, true, 'a dismissal is kept')
    assert.equal(by.get('CVE-1')!.epss, '0.50000', 'an upload without EPSS keeps the stored value')
    assert.equal(by.get('CVE-1')!.firstSeen.getTime(), t1.getTime())
    assert.equal(by.get('CVE-1')!.lastSeen.getTime(), t2.getTime())
    assert.equal(by.get('CVE-2')!.fixedAt?.getTime(), t2.getTime(), 'no longer present: marked fixed')
    assert.equal(by.get('CVE-3')!.fixedAt, null)
    assert.equal((await eventsOf(t, assetId)).length, 1, 'still one alert for the package')
    assert.equal((await eventsOf(t, assetId))[0]!.occurrences, 2)

    // CVE-2 comes back after its fix: present again
    await ingest(t, assetId, [finding('CVE-1'), finding('CVE-2', { packageVersion: '2.0', kev: true })], 5, new Date())
    assert.equal((await findingsOf(t, assetId)).find((f) => f.cveId === 'CVE-2')!.fixedAt, null)
  } finally { t.close() }
})

test('legacy per-CVE alerts fold into the package alert (advisory moved, row deleted); a package with nothing left resolves with its advisory', async () => {
  const { t, assetId } = await world()
  try {
    const legacy = await seedEvent(t.db, { assetId, details: { cve_id: 'CVE-1', package_name: 'openssl', package_type: 'deb', package_version: '1.0', fix_versions: ['1.1'], cvss_base_score: 7.5 } })
    const legacy2 = await seedEvent(t.db, { assetId, details: { cve_id: 'CVE-9', package_name: 'openssl', package_type: 'deb', package_version: '1.0', cvss_base_score: 5 } })
    const gone = await seedEvent(t.db, { assetId, details: { shape: 'package', package_name: 'zlib', package_type: 'deb', package_version: '1', cve_count: 1 } })
    await t.db.insert(advisories).values([
      { eventId: legacy, summary: 's', recommendedAction: 'r', status: 'acknowledged' },
      { eventId: gone, summary: 's2', recommendedAction: 'r2' },
    ])
    const before = await loadAlerts(t.db, assetId)
    assert.equal(before.find((a) => a.eventId === legacy)!.hasLiveAdvisory, true)
    assert.deepEqual(before.find((a) => a.eventId === legacy)!.knownCves, ['CVE-1'])
    assert.equal(before.find((a) => a.eventId === legacy2)!.hasLiveAdvisory, false)

    const { plan } = await ingest(t, assetId, [finding('CVE-1'), finding('CVE-2', { packageVersion: '1.0' })])
    assert.equal(plan.merge.length, 1)
    const kept = plan.alerts[0]!.eventId
    assert.ok([legacy, legacy2].includes(kept))
    const evs = await eventsOf(t, assetId)
    assert.equal(evs.find((e) => e.eventId === (kept === legacy ? legacy2 : legacy)), undefined, 'the folded row is deleted')
    const advs = await t.db.select().from(advisories)
    assert.equal(advs.find((a) => a.summary === 's')!.eventId, kept, 'the live advisory moved to the kept alert')
    const goneEv = evs.find((e) => e.eventId === gone)!
    assert.equal(goneEv.status, 'resolved')
    assert.equal(goneEv.resolutionNote, 'Auto-resolved: no known vulnerability left in this package in the latest SBOM')
    const goneAdv = advs.find((a) => a.summary === 's2')!
    assert.equal(goneAdv.status, 'resolved')
    assert.ok(goneAdv.resolvedAt instanceof Date)
  } finally { t.close() }
})

test('a 400-finding upload writes within D1 limits: findings inserts are cut to 100 parameters and batches stay small', async () => {
  const { t, assetId } = await world()
  try {
    const many = Array.from({ length: 400 }, (_, i) => finding(`CVE-2024-${1000 + i}`, { packageName: `pkg-${i % 20}`, packageVersion: `1.${i}`, tiEventTitles: ['x'], description: 'y'.repeat(50) }))
    t.stats.statements = 0
    const { stmts } = await ingest(t, assetId, many)
    assert.equal((await findingsOf(t, assetId)).length, 400)
    assert.equal((await eventsOf(t, assetId)).length, 20)
    assert.ok(stmts.length < 300, `${stmts.length} statements`)
    assert.ok(t.stats.statements < 400, `${t.stats.statements} executed`)
    // the same upload again is all conflicts
    await ingest(t, assetId, many)
    assert.equal((await findingsOf(t, assetId)).length, 400)
    assert.equal((await findingsOf(t, assetId)).filter((f) => f.fixedAt).length, 0)
    assert.equal(findingKey(many[0]!), `${many[0]!.cveId}::${many[0]!.packageName}::${many[0]!.packageVersion}`)
  } finally { t.close() }
})

test('recomputePackageAlerts follows the asset criticality, ignores dismissed and fixed findings, and honours each scope (150 asset ids)', async () => {
  const { t, tenantId, assetId } = await world()
  try {
    await ingest(t, assetId, [finding('CVE-1'), finding('CVE-2', { packageVersion: '2.0', cvss: 4, severity: 'medium' })], 5)
    const before = (await eventsOf(t, assetId))[0]!
    assert.equal(await recomputePackageAlerts(t.db, { tenantId }), 0, 'nothing moved')
    await t.db.update(assets).set({ criticalityScore: 10 }).where(eq(assets.assetId, assetId))
    assert.equal(await recomputePackageAlerts(t.db, { eventIds: [] }), 0)
    assert.equal(await recomputePackageAlerts(t.db, { assetIds: [] }), 0)
    const ids = Array.from({ length: 149 }, () => crypto.randomUUID())
    assert.equal(await recomputePackageAlerts(t.db, { assetIds: [...ids, assetId] }), 1)
    const after = (await eventsOf(t, assetId))[0]!
    assert.ok(Number(after.compositeRiskScore) > Number(before.compositeRiskScore), `${before.compositeRiskScore} -> ${after.compositeRiskScore}`)
    assert.ok(after.updatedAt.getTime() >= before.updatedAt.getTime())
    assert.equal(await recomputePackageAlerts(t.db, { eventIds: [after.eventId] }), 0)

    // the other tenant's alert is not in this tenant's scope; a dismissed finding does not count; a fixed alert is left alone
    const other = await seedTenant(t.db)
    const a2 = await seedAsset(t.db, { tenantId: other, hostname: 'o', criticalityScore: 5 })
    await ingest(t, a2, [finding('CVE-5')], 5)
    await t.db.update(assets).set({ criticalityScore: 9 }).where(eq(assets.assetId, a2))
    assert.equal(await refreshCveAlertScores(t.db, { tenantId }), 0)
    assert.equal(await refreshCveAlertScores(t.db, { assetIds: [a2] }), 1)
    await t.db.update(assets).set({ criticalityScore: 2 }).where(eq(assets.assetId, a2))
    await t.db.update(events).set({ status: 'resolved' }).where(eq(events.assetId, a2))
    assert.equal(await refreshCveAlertScores(t.db, { tenantId: other }), 0, 'a closed alert is not rescored')
    await t.db.update(events).set({ status: 'open' }).where(eq(events.assetId, a2))
    await t.db.update(cveFindings).set({ dismissed: true }).where(eq(cveFindings.assetId, a2))
    assert.equal(await refreshCveAlertScores(t.db, { tenantId: other }), 0, 'every finding dismissed: no basis to rescore')
  } finally { t.close() }
})

test('a 10,000-finding upload stays far under D1\'s 1000 queries per invocation and writes the same rows', async () => {
  const { t, assetId } = await world()
  try {
    // 2,000 packages with 5 CVEs each: 2,000 alerts and 10,000 findings
    const many = Array.from({ length: 10_000 }, (_, i) => finding(`CVE-2024-${10_000 + i}`, {
      packageName: `pkg-${i % 2000}`, packageVersion: '1.0', cvss: 4 + (i % 60) / 10, epss: i % 3 === 0 ? null : 0.01 * (i % 50),
      kev: i % 97 === 0, tiEventTitles: i % 11 === 0 ? ['t'] : [], description: 'y'.repeat(120), fixVersions: ['2.0'], cweIds: ['CWE-1'],
    }))
    t.stats.statements = 0
    const { plan } = await ingest(t, assetId, many)
    assert.equal(plan.alerts.length, 2000)
    assert.ok(t.stats.statements <= 200, `${t.stats.statements} statements executed`)
    assert.equal((await eventsOf(t, assetId)).length, 2000)
    const fs = await findingsOf(t, assetId)
    assert.equal(fs.length, 10_000)
    const one = fs.find((f) => f.cveId === 'CVE-2024-10004')!        // i = 4: epss 0.04, cvss 4.4
    assert.deepEqual([one.packageName, one.cvss, one.epss, one.kev, one.dismissed, one.fixedAt, one.fixVersions, one.cweIds, one.description.length, one.eventId !== null],
      ['pkg-4', '4.4', '0.04000', false, false, null, ['2.0'], ['CWE-1'], 120, true])
    assert.ok(fs.every((f) => f.eventId))
    // the second upload (every alert updated, half the findings gone) is also set-based
    t.stats.statements = 0
    await ingest(t, assetId, many.slice(0, 5000))
    assert.ok(t.stats.statements <= 200, `${t.stats.statements} statements executed on the second upload`)
    assert.equal((await findingsOf(t, assetId)).filter((f) => f.fixedAt === null).length, 5000)
    assert.ok((await eventsOf(t, assetId)).every((e) => e.occurrences >= 1))
    // a rescore of all 2,000 alerts after a criticality change is also a handful of statements
    await t.db.update(assets).set({ criticalityScore: 10 }).where(eq(assets.assetId, assetId))
    t.stats.statements = 0
    const moved = await recomputePackageAlerts(t.db, { assetIds: [assetId] })
    assert.ok(moved > 0)
    assert.ok(t.stats.statements <= 50, `${t.stats.statements} statements executed by the rescore`)
    assert.equal(await recomputePackageAlerts(t.db, { assetIds: [assetId] }), 0, 'and the rows hold the new values')
  } finally { t.close() }
})

test('an alert folded into the kept one takes the live advisory of the legacy alert with it; an unrelated advisory is untouched; the legacy alert is deleted', async () => {
  const { t, assetId } = await world()
  try {
    // the kept alert (package shape) has no advisory; the legacy per-CVE alert of the same package has an acknowledged one;
    // another package's alert has an open one that no fold touches
    const pkg = await seedEvent(t.db, { assetId, details: { shape: 'package', package_name: 'openssl', package_type: 'deb', package_version: '1.0', cve_count: 1 } })
    const legacy = await seedEvent(t.db, { assetId, details: { cve_id: 'CVE-1', package_name: 'openssl', package_type: 'deb', package_version: '1.0', cvss_base_score: 7.5 } })
    const other = await seedEvent(t.db, { assetId, details: { shape: 'package', package_name: 'zlib', package_type: 'deb', package_version: '1', cve_count: 1 } })
    await t.db.insert(advisories).values([
      { eventId: legacy, summary: 'the live one', recommendedAction: 'r', status: 'acknowledged' },
      { eventId: other, summary: 'untouched', recommendedAction: 'r', status: 'open' },
    ])
    const findings = [finding('CVE-1'), finding('CVE-X', { packageName: 'zlib', packageVersion: '1' })]
    const existing = await loadAlerts(t.db, assetId)
    const plan = planPackageAlerts({ findings, existing, criticality: 5, newId: () => crypto.randomUUID() })
    assert.ok(plan.merge.some((m) => m.moveAdvisory), 'the plan moves the advisory')
    await runBatches(t.db, planStatements(t.db, assetId, plan, findings, new Date()))
    const advs = await t.db.select().from(advisories)
    assert.equal(advs.length, 2)
    assert.equal(advs.find((a) => a.summary === 'the live one')!.eventId, pkg, 'the advisory moved to the kept alert')
    assert.equal(advs.find((a) => a.summary === 'the live one')!.status, 'acknowledged')
    assert.equal(advs.find((a) => a.summary === 'untouched')!.eventId, other)
    const evs = await t.db.select().from(events).where(eq(events.assetId, assetId))
    assert.equal(evs.find((e) => e.eventId === legacy), undefined, 'the legacy alert is deleted')
    assert.ok(evs.find((e) => e.eventId === pkg) && evs.find((e) => e.eventId === other))
  } finally { t.close() }
})

test('planSettings reads the inventory facts the package knowledge rules check (step 6); a replan gives a VM\'s firmware alert the rule verdict', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const vm = await seedAsset(t.db, { tenantId, hostname: 'vm', criticalityScore: 5, endpointInventory: {
      platform: 'linux', os: { build: '7.0.0-48-generic' }, hardware: { manufacturer: 'VMware, Inc.', model: 'VMware Virtual Platform', form_factor: 'virtual' },
      network: { listening: [{ port: 22, protocol: 'tcp', process: 'sshd', local_only: false }] }, software: [{ name: 'x' }] } })
    const bare = await seedAsset(t.db, { tenantId, hostname: 'bare', criticalityScore: 5 })
    const s = await planSettings(t.db, vm)
    assert.deepEqual(s.host, { platform: 'linux', virtual: true, runningKernel: '7.0.0-48-generic', listening: [{ port: 22, protocol: 'tcp', process: 'sshd', localOnly: false }] })
    assert.equal((await planSettings(t.db, bare)).host, null, 'no inventory: no facts')

    const fw = finding('CVE-1', { packageName: 'linux-firmware', packageVersion: '20260401', fixVersions: ['20260501'] })
    await ingest(t, vm, [fw])
    assert.equal(((await eventsOf(t, vm))[0]!.details as any).ai_triage, undefined, 'the test ingest passes no host facts')
    await replanAssets(t.db, [vm])
    const [ev] = await eventsOf(t, vm)
    assert.deepEqual([ev!.status, (ev!.details as any).ai_triage.run, (ev!.details as any).ai_triage.justification], ['open', 'rule', 'component_not_present'])
  } finally { t.close() }
})
