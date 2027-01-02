// The nightly archive job (services/assetArchive.ts) on D1: what it archives, what it deletes, the audit rows.
import test from 'node:test'
import assert from 'node:assert/strict'
import { eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { agents, assets, auditLogs, events, integrations, sourceRecords } from '../db/schema.d1'
import { archiveStaleDiscovered } from './assetArchive'

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - days * DAY)
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

test('archiving an asset moves exactly the rows the Postgres CTEs moved', async () => {
  const t = testDb()
  try {
    const d = t.db
    const t1 = await seedTenant(d)
    const t2 = await seedTenant(d)
    const stale = { inMyAssets: false, lastScanned: ago(40), updatedAt: ago(40), createdAt: ago(60) }
    const A = await seedAsset(d, { tenantId: t1, hostname: 'A-stale', ...stale })
    const B = await seedAsset(d, { tenantId: t1, hostname: 'B-seen-lately', ...stale, lastScanned: ago(5) })
    const C = await seedAsset(d, { tenantId: t1, hostname: 'C-my-asset', ...stale, inMyAssets: true })
    const D = await seedAsset(d, { tenantId: t1, hostname: 'D-retired', ...stale, lifecycle: 'retired' })
    const E = await seedAsset(d, { tenantId: t1, hostname: 'E-listed', ...stale })
    const F = await seedAsset(d, { tenantId: t1, hostname: 'F-agent-host', ...stale })
    const G = await seedAsset(d, { tenantId: t1, hostname: 'G-changed-lately', ...stale, updatedAt: ago(3) })
    const H = await seedAsset(d, { tenantId: t1, hostname: 'H-record-removed', ...stale })
    const I = await seedAsset(d, { tenantId: t1, hostname: 'I-agent-retired', ...stale })
    const J = await seedAsset(d, { tenantId: t1, hostname: 'J-never-seen', inMyAssets: false, lastScanned: null, updatedAt: ago(40), createdAt: ago(40) })
    const K = await seedAsset(d, { tenantId: t2, hostname: 'K-other-tenant', ...stale, inventoryCollectedAt: ago(35) })
    const L = await seedAsset(d, { tenantId: null, hostname: 'L-no-tenant', ...stale })
    const M = await seedAsset(d, { tenantId: t1, hostname: 'M-inventory-recent', ...stale, inventoryCollectedAt: ago(2) })
    const already = await seedAsset(d, { tenantId: t1, hostname: 'already', ...stale, archivedAt: ago(10) })
    const [integ] = await d.insert(integrations).values({ tenantId: t1, kind: 'x', name: 'tool' }).returning()
    await d.insert(sourceRecords).values([
      { integrationId: integ!.integrationId, tenantId: t1, externalId: '1', data: {}, hash: 'h', assetId: E },
      { integrationId: integ!.integrationId, tenantId: t1, externalId: '2', data: {}, hash: 'h', assetId: H, removedAt: ago(1) },
    ])
    await d.insert(agents).values([
      { tenantId: t1, name: 'live', apiKeyHash: 'h', hostAssetId: F },
      { tenantId: t1, name: 'gone', apiKeyHash: 'h', hostAssetId: I, retiredAt: ago(1) },
    ])

    const before = Date.now()
    assert.deepEqual(await archiveStaleDiscovered(d), { archived: 6, deleted: 0 })
    const archived = (await d.select().from(assets)).filter((x) => x.archivedAt && x.assetId !== already).map((x) => x.hostname).sort()
    assert.deepEqual(archived, ['A-stale', 'H-record-removed', 'I-agent-retired', 'J-never-seen', 'K-other-tenant', 'L-no-tenant'], 'archived: stale Discovered, nothing listing them')
    for (const keep of [B, C, D, E, F, G, M]) assert.equal((await d.select().from(assets).where(eq(assets.assetId, keep)))[0]!.archivedAt, null)
    const stamp = (await d.select().from(assets).where(eq(assets.assetId, A)))[0]!.archivedAt!
    assert.equal(stamp.getTime() >= before - 5, true)
    assert.equal((await d.select().from(assets).where(eq(assets.assetId, already)))[0]!.archivedAt!.getTime() < before - 5 * DAY, true, 'an earlier archive keeps its date')

    const logs = await d.select().from(auditLogs).where(eq(auditLogs.actionType, 'asset.archive'))
    const byTenant = new Map(logs.map((l) => [l.tenantId, l]))
    assert.equal(logs.length, 3, 'one row per tenant, the tenant-less group included')
    assert.equal(byTenant.get(t1)!.targetEntity, '4 assets')
    assert.deepEqual(byTenant.get(t1)!.newState, { archived: 4, unseen_days: 30 })
    assert.equal(byTenant.get(t2)!.targetEntity, '1 assets')
    assert.equal(byTenant.get(null)!.targetEntity, '1 assets')
    assert.equal(byTenant.get(t1)!.userId, null)
    assert.match(String(t.raw.prepare('SELECT timestamp ts FROM audit_logs LIMIT 1').get()!.ts), ISO)

    // a second run archives nothing and logs nothing new
    assert.deepEqual(await archiveStaleDiscovered(d), { archived: 0, deleted: 0 })
    assert.equal((await d.select().from(auditLogs).where(eq(auditLogs.actionType, 'asset.archive'))).length, 3)
  } finally { t.close() }
})

test('deleting archived assets leaves what was seen again, My Assets and recent archives', async () => {
  const t = testDb()
  try {
    const d = t.db
    const t1 = await seedTenant(d)
    const base = { tenantId: t1, inMyAssets: false, createdAt: ago(300), updatedAt: ago(300) }
    const gone = await seedAsset(d, { ...base, hostname: 'gone', archivedAt: ago(100), lastScanned: ago(200) })
    const goneNever = await seedAsset(d, { ...base, hostname: 'gone-never', archivedAt: ago(100) })
    const back = await seedAsset(d, { ...base, hostname: 'back', archivedAt: ago(100), lastScanned: ago(2) })
    const mine = await seedAsset(d, { ...base, hostname: 'mine', inMyAssets: true, archivedAt: ago(100), lastScanned: ago(200) })
    const recent = await seedAsset(d, { ...base, hostname: 'recent', archivedAt: ago(10), lastScanned: ago(200) })
    const ev = await seedEvent(d, { assetId: gone })
    const [integ] = await d.insert(integrations).values({ tenantId: t1, kind: 'x', name: 'tool' }).returning()
    await d.insert(sourceRecords).values({ integrationId: integ!.integrationId, tenantId: t1, externalId: '1', data: {}, hash: 'h', assetId: gone })
    await d.insert(agents).values({ tenantId: t1, name: 'ag', apiKeyHash: 'h', hostAssetId: goneNever })

    assert.deepEqual(await archiveStaleDiscovered(d), { archived: 0, deleted: 2 })
    assert.deepEqual((await d.select().from(assets)).map((a) => a.hostname).sort(), ['back', 'mine', 'recent'])
    assert.equal((await d.select().from(events).where(eq(events.eventId, ev))).length, 0, 'its alerts go with it')
    assert.equal((await d.select().from(sourceRecords))[0]!.assetId, null, 'a tool record stays, unlinked')
    assert.equal((await d.select().from(agents))[0]!.hostAssetId, null)
    const log = (await d.select().from(auditLogs).where(eq(auditLogs.actionType, 'asset.archive_delete')))[0]!
    assert.equal(log.targetEntity, '2 assets')
    assert.deepEqual(log.newState, { deleted: 2, archived_days: 90 })
    assert.equal(log.tenantId, t1)
    void back; void mine; void recent
  } finally { t.close() }
})

test('bulk delete of 150 assets uses one json_each list and leaves their children per FK rules', async () => {
  const t = testDb()
  try {
    const d = t.db
    const t1 = await seedTenant(d)
    const keep = await seedAsset(d, { tenantId: t1, hostname: 'keep', inMyAssets: true })
    const keepEvent = await seedEvent(d, { assetId: keep })
    const ids: string[] = []
    for (let i = 0; i < 150; i++) {
      const id = await seedAsset(d, { tenantId: t1, hostname: `old${i}`, inMyAssets: false, createdAt: ago(300), updatedAt: ago(300), archivedAt: ago(100) })
      ids.push(id)
      await seedEvent(d, { assetId: id })
    }
    await d.insert(agents).values({ tenantId: t1, name: 'ag', apiKeyHash: 'h', hostAssetId: ids[0]! })
    t.stats.statements = 0
    assert.deepEqual(await archiveStaleDiscovered(d), { archived: 0, deleted: 150 })
    assert.equal(t.stats.statements <= 6, true, `a few statements, not one per asset (${t.stats.statements})`)
    assert.deepEqual((await d.select().from(assets)).map((a) => a.assetId), [keep])
    assert.deepEqual((await d.select().from(events)).map((e) => e.eventId), [keepEvent], 'every deleted asset took its alerts along')
    assert.equal((await d.select().from(agents))[0]!.hostAssetId, null)
    const logs = await d.select().from(auditLogs).where(eq(auditLogs.actionType, 'asset.archive_delete'))
    assert.deepEqual(logs.map((l) => l.targetEntity), ['150 assets'])
  } finally { t.close() }
})

test('with a tenant (a tenant user\'s manual drift run), only that tenant\'s devices are archived or deleted', async () => {
  const t = testDb()
  try {
    const d = t.db
    const t1 = await seedTenant(d)
    const t2 = await seedTenant(d)
    const stale = { inMyAssets: false, lastScanned: ago(40), updatedAt: ago(40), createdAt: ago(60) }
    const mine = await seedAsset(d, { tenantId: t1, hostname: 'mine-stale', ...stale })
    const theirs = await seedAsset(d, { tenantId: t2, hostname: 'their-stale', ...stale })
    const theirsOld = await seedAsset(d, { tenantId: t2, hostname: 'their-archived-long-ago', inMyAssets: false,
      createdAt: ago(300), updatedAt: ago(300), archivedAt: ago(100) })
    const archivedAt = async (id: string) => (await d.select().from(assets).where(eq(assets.assetId, id)))[0]?.archivedAt ?? null

    assert.deepEqual(await archiveStaleDiscovered(d, t1), { archived: 1, deleted: 0 })
    assert.notEqual(await archivedAt(mine), null)
    assert.equal(await archivedAt(theirs), null, 'another tenant\'s device is not archived')
    assert.equal((await d.select().from(assets).where(eq(assets.assetId, theirsOld))).length, 1, 'nor deleted')

    assert.deepEqual(await archiveStaleDiscovered(d), { archived: 1, deleted: 1 }, 'the nightly run still covers every tenant')
  } finally { t.close() }
})
