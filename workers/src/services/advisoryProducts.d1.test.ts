// R12 on D1 (services/advisoryProducts.ts): run through matchIocs as every caller does, so R6's own reconciliation
// is shown to leave R12's alerts alone.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq, sql } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { assetSoftware, events, tiEvents } from '../db/schema.d1'
import { matchIocs } from './iocMatch'
import { listMycertAdvisories, mycertSummary } from './mycertAdvisories'

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const pc1 = await seedAsset(t.db, { tenantId, hostname: 'pc1' })
  const pc2 = await seedAsset(t.db, { tenantId, hostname: 'pc2' })
  const srv = await seedAsset(t.db, { tenantId, hostname: 'srv' })
  await t.db.insert(assetSoftware).values([
    { assetId: pc1, name: 'Google Chrome', version: '148.0.7778.50' },
    { assetId: pc1, name: 'Java(TM) SE Development Kit 17.0.8 (64-bit)', version: '17.0.8.0' },
    // two copies of one product on one device (JOJOCHAW, 22 Dec): one alert naming both, not one copy lost
    { assetId: pc1, name: 'Java(TM) SE Development Kit 21.0.1 (64-bit)', version: '21.0.1.0' },
    { assetId: pc2, name: 'Google Chrome', version: '159.0.8154.110' },
    { assetId: pc2, name: 'Java(TM) SE Development Kit 22.0.2 (64-bit)', version: '22.0.2.0' },
    // a distribution package is never compared with an upstream fix (and is not a program in the knowledge file)
    { assetId: srv, name: 'chromium', version: '140.0.1-0ubuntu1' },
  ])
  await t.db.insert(tiEvents).values([
    { tenantId: null, title: 'MyCERT MA-1456: Google Chromium V8 Out-of-Bounds Read and Write', status: 'published', distribution: 'platform', threatLevel: 'high',
      origin: 'mycert', externalId: 'MA-1456.062026', exploitedCves: [],
      sourceMeta: { affected_lines: ['Google Chrome versions prior to 149.0.7827.102 - Linux', 'Google Chrome versions prior to 149.0.7827.103 - Mac'] } },
    // saved before 22 Dec: only the first column of its table (products), no affected_lines; exploited per MyCERT
    { tenantId: null, title: 'MyCERT MA-1521: Critical Heap Buffer Overflow Vulnerability', status: 'published', distribution: 'platform', threatLevel: 'medium',
      origin: 'mycert', externalId: 'MA-1521.122026', exploitedCves: ['CVE-2026-1'],
      sourceMeta: { products: ['Oracle JDK / OpenJDK 17 | 17.0.0 - 17.0.17', 'Oracle JDK / OpenJDK 21 | 21.0.0 - 21.0.9'] } },
  ])
  return { t, tenantId, pc1, pc2, srv }
}
const r12 = async (t: ReturnType<typeof testDb>) => (await t.db.select().from(events).where(eq(events.eventType, 'cti_match')))
  .filter((e) => (e.details as any)?.rule === 'R12')

test('R12 raises one alert per device, advisory and program below the fix; R6 leaves it alone; an update resolves it', async () => {
  const { t, pc1 } = await world()
  try {
    const first = await matchIocs(t.db, { all: true })
    let alerts = await r12(t)
    assert.equal(first.created, 2)
    assert.deepEqual(alerts.map((e) => [e.assetId, (e.details as any).indicator_value, e.severity, e.status]).sort(),
      [[pc1, 'MA-1456.062026:google-chrome', 'high', 'open'], [pc1, 'MA-1521.122026:jdk', 'high', 'open']].sort())
    const jdk = alerts.find((e) => (e.details as any).product === 'jdk')!.details as any
    assert.deepEqual([jdk.match_kind, jdk.exploited, jdk.last_affected_version, jdk.installed_version], ['watchlist', true, '17.0.17', '17.0.8.0'])
    assert.deepEqual(jdk.installed.map((c: any) => [c.version, c.last_affected_version]), [['17.0.8.0', '17.0.17'], ['21.0.1.0', '21.0.9']])

    // a second run (R6's reconciliation included) changes nothing
    const again = await matchIocs(t.db, { all: true })
    assert.deepEqual([again.created, again.resolved], [0, 0])
    assert.equal((await r12(t)).filter((e) => e.status === 'open').length, 2)

    // the device updates Chrome past the fix: that alert resolves, the JDK one stays
    await t.db.update(assetSoftware).set({ version: '149.0.7827.110' }).where(eq(assetSoftware.name, 'Google Chrome'))
    const after = await matchIocs(t.db, { assetId: pc1 })
    assert.equal(after.resolved, 1)
    alerts = await r12(t)
    assert.deepEqual(alerts.map((e) => [(e.details as any).product, e.status]).sort(), [['google-chrome', 'resolved'], ['jdk', 'open']])
  } finally { t.close() }
})

// The MyCERT page's "touching our devices" (services/mycertAdvisories.ts) counts R12 alerts too: they name their
// advisory in details.ti_event_ids, with no indicator link (Firefox vs MA-1443 on LAB-WIN11, 29 Dec, counted 0).
test('an open R12 alert makes its advisory touch that device; resolved, it no longer does', async () => {
  const { t, tenantId } = await world()
  try {
    await matchIocs(t.db, { all: true })
    const here = sql`a.tenant_id = ${tenantId}`
    let list = await listMycertAdvisories(t.db, here)
    const counts = (l: typeof list) => Object.fromEntries(l.map((a) => [a.id, [a.devices, a.alerts]]))
    assert.deepEqual(counts(list), { 'MA-1456.062026': [1, 1], 'MA-1521.122026': [1, 1] })
    assert.equal(mycertSummary(list).affecting, 2)
    // another tenant's devices are not counted
    assert.deepEqual(counts(await listMycertAdvisories(t.db, sql`a.tenant_id = 'other'`)), { 'MA-1456.062026': [0, 0], 'MA-1521.122026': [0, 0] })

    await t.db.update(assetSoftware).set({ version: '149.0.7827.110' }).where(eq(assetSoftware.name, 'Google Chrome'))
    await matchIocs(t.db, { all: true })
    list = await listMycertAdvisories(t.db, here)
    assert.deepEqual(counts(list), { 'MA-1456.062026': [0, 0], 'MA-1521.122026': [1, 1] })
  } finally { t.close() }
})

// LAB-WIN11, 2 Jan: Firefox 150.0 raised an R12 alert (MA-1443, which lists no CVE) AND an SBOM package alert for the
// firefox 150.0 binary: one program, two alerts. The package alert now carries the advisory and the R12 alert goes.
test('R12 folds into the SBOM package alert of the same program and version, and comes back when that alert goes', async () => {
  const { t, tenantId, pc1, pc2 } = await world()
  try {
    await t.db.insert(assetSoftware).values({ assetId: pc2, name: 'Mozilla Firefox (x64 en-US)', version: '150.0' })
    const [ma1443] = await t.db.insert(tiEvents).values({ tenantId: null, title: 'MyCERT MA-1443: Mozilla Products Multiple Vulnerabilities',
      status: 'published', distribution: 'platform', threatLevel: 'medium', origin: 'mycert', externalId: 'MA-1443.052026', exploitedCves: [],
      sourceMeta: { affected_lines: ['Firefox versions prior to 150.0.3'] } }).returning()
    // first the R12 alert alone (no SBOM yet)
    await matchIocs(t.db, { all: true })
    const fx = () => r12(t).then((l) => l.find((e) => (e.details as any).product === 'firefox')!)
    assert.equal((await fx()).status, 'open')

    // the SBOM finds the binary: a package alert of the same version; JDK 17.0.8 as a package covers only one of pc1's two copies
    const pkg = (assetId: string, name: string, version: string) => t.db.insert(events).values({ assetId, eventType: 'cve_detected', severity: 'critical',
      details: { shape: 'package', package_name: name, package_version: version, cve_count: 3 } }).returning().then((r) => r[0]!.eventId)
    const fxPkg = await pkg(pc2, 'firefox', '150.0')
    const jdkPkg = await pkg(pc1, 'jdk', '17.0.8')
    const res = await matchIocs(t.db, { all: true })
    assert.equal(res.resolved, 1)
    const merged = await fx()
    assert.deepEqual([merged.status, merged.resolutionNote], ['resolved', 'Auto-resolved: the SBOM alert for the same program and version now carries this advisory'])
    const [fxRow] = await t.db.select().from(events).where(eq(events.eventId, fxPkg))
    assert.deepEqual((fxRow!.details as any).advisories, [{ id: ma1443!.tiEventId, external_id: 'MA-1443', title: 'MyCERT MA-1443: Mozilla Products Multiple Vulnerabilities',
      exploited: false, url: (merged.details as any).advisory_url, fixed_version: '150.0.3' }])
    // JDK: one copy (21.0.1) has no package alert, so the R12 alert stays and the package alert carries nothing
    assert.equal((await r12(t)).find((e) => (e.details as any).product === 'jdk')!.status, 'open')
    const [jdkRow] = await t.db.select().from(events).where(eq(events.eventId, jdkPkg))
    assert.equal((jdkRow!.details as any).advisories, undefined)
    // the advisory still touches pc2, through the package alert; a second run changes nothing
    const counts = Object.fromEntries((await listMycertAdvisories(t.db, sql`a.tenant_id = ${tenantId}`)).map((a) => [a.id, [a.devices, a.alerts]]))
    assert.deepEqual(counts['MA-1443.052026'], [1, 1])
    const again = await matchIocs(t.db, { all: true })
    assert.deepEqual([again.created, again.reopened, again.resolved], [0, 0, 0])

    // the package alert closes (say the SBOM stops seeing the binary) while the inventory still shows 150.0: R12 reopens
    await t.db.update(events).set({ status: 'resolved' }).where(eq(events.eventId, fxPkg))
    const back = await matchIocs(t.db, { all: true })
    assert.equal(back.reopened, 1)
    assert.equal((await fx()).status, 'open')
  } finally { t.close() }
})
