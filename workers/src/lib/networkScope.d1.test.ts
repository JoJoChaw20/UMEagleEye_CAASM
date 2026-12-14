// resolveNetworkScope (lib/networkScope.ts) on D1: the one-UPDATE widening of old /24 keys inside a reported subnet.
// Expected values come from the Postgres code of e2e48f7 (selectDistinct keys, inArray lists, the ended-first UPDATE).
import test, { after, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import { and, eq, isNull } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedTenant } from '../db/testing/seed'
import { assetAddresses } from '../db/schema.d1'
import { resolveNetworkScope } from './networkScope'

before(() => { mock.method(console, 'log', () => {}) })
after(() => { mock.restoreAll() })

async function addr(t: ReturnType<typeof testDb>, tenantId: string, ip: string, networkKey: string | null, ended = false) {
  const assetId = await seedAsset(t.db, { tenantId, hostname: `h-${ip}`, ipAddress: ip })
  await t.db.insert(assetAddresses).values({ assetId, tenantId, networkKey, ipAddress: ip, endedAt: ended ? new Date() : null })
  return assetId
}

test('a tenant with no keys, or none for a tenant-less upload, resolves to the /24', async () => {
  const t = testDb()
  try {
    assert.equal((await resolveNetworkScope(t.db, null, '10.0.0.0/22')).keyFor('10.0.1.5'), '10.0.1.0/24')
    const tenantId = await seedTenant(t.db)
    const scope = await resolveNetworkScope(t.db, tenantId, null)
    assert.equal(scope.keyFor('10.0.1.5'), '10.0.1.0/24')
    assert.equal(scope.keyFor('fe80::1'), null)
    assert.deepEqual(scope.widen, [])
  } finally { t.close() }
})

test('old /24 keys inside the reported subnet are widened to it once, current rows only collide-free', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const other = await seedTenant(t.db)
    await addr(t, tenantId, '10.0.0.5', '10.0.0.0/24')
    await addr(t, tenantId, '10.0.1.5', '10.0.1.0/24')
    await addr(t, tenantId, '10.0.2.5', '10.0.2.0/24', true)          // an ended row is widened too (its key is inside)
    await addr(t, tenantId, '192.168.1.5', '192.168.1.0/24')           // outside: stays
    await addr(t, other, '10.0.0.5', '10.0.0.0/24')                     // another tenant: stays
    const scope = await resolveNetworkScope(t.db, tenantId, '10.0.0.0/22')
    assert.deepEqual([...scope.widen].sort(), ['10.0.0.0/24', '10.0.1.0/24', '10.0.2.0/24'])
    assert.equal(scope.widenTo, '10.0.0.0/22')
    assert.equal(scope.keyFor('10.0.3.9'), '10.0.0.0/22')
    const keys = (id: string) => t.raw.prepare('SELECT network_key AS k FROM asset_addresses WHERE tenant_id = ? ORDER BY ip_address').all(id).map((r) => (r as { k: string }).k)
    assert.deepEqual(keys(tenantId), ['10.0.0.0/22', '10.0.0.0/22', '10.0.0.0/22', '192.168.1.0/24'])
    assert.deepEqual(keys(other), ['10.0.0.0/24'])
    // idempotent: now the key is the /22 and nothing is left to widen
    const again = await resolveNetworkScope(t.db, tenantId, '10.0.0.0/22')
    assert.deepEqual(again.widen, [])
  } finally { t.close() }
})

test('a current row whose IP is already current under the wider key is ended first, so the unique index holds', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const narrow = await addr(t, tenantId, '10.0.0.5', '10.0.0.0/24')
    await addr(t, tenantId, '10.0.0.5', '10.0.0.0/22')                  // the same IP, current, under the wide key
    await resolveNetworkScope(t.db, tenantId, '10.0.0.0/22')
    const current = await t.db.select().from(assetAddresses).where(and(eq(assetAddresses.tenantId, tenantId), isNull(assetAddresses.endedAt)))
    assert.equal(current.length, 1)
    assert.ok(!current.some((c) => c.assetId === narrow), 'the narrow row was ended')
    const ended = await t.db.select().from(assetAddresses).where(eq(assetAddresses.assetId, narrow))
    assert.ok(ended[0]!.endedAt instanceof Date)
    assert.equal(ended[0]!.networkKey, '10.0.0.0/22')
  } finally { t.close() }
})

test('widening 200 old /24 keys under a /16 (lists over 100) works in a few statements', async () => {
  const t = testDb()
  try {
    const tenantId = await seedTenant(t.db)
    const values = Array.from({ length: 200 }, (_, i) => `('${tenantId}', 'a${i}')`)
    t.raw.exec(`INSERT INTO assets (tenant_id, hostname) VALUES ${values.join(',')}`)
    t.raw.prepare(`INSERT INTO asset_addresses (asset_id, tenant_id, network_key, ip_address)
      SELECT asset_id, tenant_id, '10.0.' || (CAST(substr(hostname, 2) AS INTEGER)) || '.0/24', '10.0.' || CAST(substr(hostname, 2) AS INTEGER) || '.5' FROM assets WHERE tenant_id = ?`).run(tenantId)
    const from = t.stats.statements
    const scope = await resolveNetworkScope(t.db, tenantId, '10.0.0.0/16')
    assert.equal(scope.widen.length, 200)
    assert.ok(t.stats.statements - from < 6, `${t.stats.statements - from} statements`)
    const n = t.raw.prepare("SELECT count(*) AS n FROM asset_addresses WHERE network_key = '10.0.0.0/16'").get() as { n: number }
    assert.equal(Number(n.n), 200)
  } finally { t.close() }
})
