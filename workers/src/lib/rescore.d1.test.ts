// Bulk and single rescoring (lib/rescore.ts) on D1.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { assets } from '../db/schema.d1'
import { ACTIVE_MODEL, planRescore, rescoreAssets, scoreAsset } from './rescore'

const expected = (a: { deviceType: string; hostname: string | null; isInternetFacing: boolean }) =>
  scoreAsset({ deviceType: a.deviceType, deviceTypeSource: 'auto', isInternetFacing: a.isInternetFacing, hostname: a.hostname, osInfo: {}, owner: null }, ACTIVE_MODEL)

test('rescore updates scores for 150 assets within the 100-parameter limit', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenantId = await seedTenant(d)
    const other = await seedTenant(d)
    const ids: string[] = []
    for (let i = 0; i < 150; i++) {
      ids.push(await seedAsset(d, { tenantId, hostname: i % 2 ? `srv-${i}` : `pc-${i}`, deviceType: i % 3 === 0 ? 'server' : 'workstation', isInternetFacing: i % 5 === 0, criticalityScore: 0, criticalityModel: 2 }))
    }
    const pinned = await seedAsset(d, { tenantId, hostname: 'pinned', deviceType: 'server', criticalityScore: 1, criticalityOverride: 7, criticalityModel: 2 })
    const foreign = await seedAsset(d, { tenantId: other, hostname: 'foreign', deviceType: 'server', criticalityScore: 0, criticalityModel: 2 })

    // by tenant: one read, the writes in batches of up to 100 statements
    t.stats.statements = 0
    const plan = await rescoreAssets(d, tenantId)
    assert.equal(plan.scanned, 151)
    assert.equal(plan.model, ACTIVE_MODEL)
    assert.equal(plan.scoresChanged >= 150, true)
    const rows = await d.select().from(assets).where(eq(assets.tenantId, tenantId))
    for (const r of rows.filter((x) => x.assetId !== pinned)) {
      assert.equal(r.criticalityScore, expected(r), `${r.hostname} scored from its own facts`)
      assert.equal(r.criticalityModel, ACTIVE_MODEL)
    }
    const pin = rows.find((r) => r.assetId === pinned)!
    assert.equal(pin.criticalityScore, 7, 'a level a person set stays')
    assert.equal(pin.criticalityOverride, 7)
    assert.equal((await d.select().from(assets).where(eq(assets.assetId, foreign)))[0]!.criticalityScore, 0, 'another tenant is untouched')
    assert.equal(t.stats.statements <= 155, true, `one read and one update per changed asset (${t.stats.statements})`)

    // by id: 150 ids as one parameter; nothing left to change
    const again = await rescoreAssets(d, tenantId, ids)
    assert.equal(again.scanned, 150)
    assert.deepEqual(again.changes, [])
    assert.equal(again.scoresChanged, 0)

    // scope: My Assets or Discovered only
    await d.update(assets).set({ inMyAssets: true, criticalityScore: 0 }).where(eq(assets.assetId, ids[0]!))
    const mine = await rescoreAssets(d, tenantId, undefined, { myAssetsOnly: true })
    assert.equal(mine.scanned, 1)
    assert.equal(mine.changes.length, 1)
    const disc = await rescoreAssets(d, tenantId, undefined, { discoveredOnly: true })
    assert.equal(disc.scanned, 150)
    assert.deepEqual(await rescoreAssets(d, null), { scanned: 0, changes: [], model: ACTIVE_MODEL, scoresChanged: 0 })
    assert.equal((await rescoreAssets(d, tenantId, ['00000000-0000-0000-0000-000000000000'])).scanned, 0)
  } finally { t.close() }
})

test('rescore refreshes posture, the type hint and the stored baseline of an agent asset', async () => {
  const t = testDb()
  try {
    const d = t.db
    const tenantId = await seedTenant(d)
    const id = await seedAsset(d, {
      tenantId, hostname: 'laptop', deviceType: 'unknown', deviceTypeSource: 'auto', criticalityScore: 0, criticalityModel: 2,
      macAddress: 'aa:bb:cc:dd:ee:ff', osInfo: { name: 'Windows 11', os_family: 'windows' }, inventoryCollectedAt: new Date('2026-12-01T00:00:00.000Z'),
      endpointInventory: { platform: 'windows', os: { name: 'Windows 11', role: 'workstation' }, security: { firewall: { enabled: true } } },
      baselineState: { auto_set: true, device_type: 'unknown' },
    })
    const plan = await rescoreAssets(t.db, tenantId, [id])
    assert.equal(plan.changes.length, 1)
    const row = (await d.select().from(assets).where(eq(assets.assetId, id)))[0]!
    assert.equal(row.criticalityModel, ACTIVE_MODEL)
    assert.equal(row.postureModel !== null, true, 'posture assessed from the stored inventory')
    assert.equal(row.postureAssessedAt?.toISOString(), '2026-12-01T00:00:00.000Z', 'assessed when the agent collected the facts')
    assert.deepEqual(typeof row.postureChecks, 'object')
    assert.equal(row.updatedAt instanceof Date, true)
    assert.equal('deviceTypeHint' in row, true)
  } finally { t.close() }
})

test('a trimmed inventory is never re-scored for posture', () => {
  const base = { assetId: 'a', deviceType: 'workstation', isInternetFacing: false, hostname: 'pc', osInfo: null, criticalityScore: 0, owner: null, postureModel: 0,
    endpointInventory: { platform: 'windows', security: { disk_encryption: [], antivirus: [] } } } as any
  assert.ok(planRescore([base]).changes.some((c) => c.posture), 'a whole inventory is scored')
  const cut = planRescore([{ ...base, endpointInventory: { ...base.endpointInventory, truncated: true } }])
  assert.equal(cut.changes.some((c) => c.posture), false)
})
