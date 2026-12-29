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
