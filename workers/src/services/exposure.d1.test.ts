// applyExposures (services/exposure.ts) on D1: raise, refresh, reopen and close exposure alerts.
// The behaviour is that of the Postgres version at 1d84635 (one read, then one batch).
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { assets, events } from '../db/schema.d1'
import { applyExposures } from './exposure'

const PENDING_AREAS = [/threat-intel matching failed/]
const TELNET = [{ port: 23, protocol: 'tcp', service: 'telnet' }]
const none: unknown[] = []

async function exposures(t: ReturnType<typeof testDb>, assetId: string) {
  return t.db.select().from(events).where(and(eq(events.assetId, assetId), eq(events.eventType, 'exposure')))
}

test('applyExposures raises, refreshes, closes and reopens an exposure alert', async () => {
  const t = testDb()
  const errors = catchErrors()
  try {
    const tenantId = await seedTenant(t.db)
    const a = await seedAsset(t.db, { tenantId, hostname: 'h1', ipAddress: '10.0.0.1', deviceType: 'server', osInfo: { services: TELNET } })
    const t0 = new Date('2026-12-01T10:00:00.000Z')

    assert.deepEqual(await applyExposures(t.db, [], null, t0), { created: 0, refreshed: 0, reopened: 0, resolved: 0 })
    assert.deepEqual(await applyExposures(t.db, [a, a], null, t0), { created: 1, refreshed: 0, reopened: 0, resolved: 0 })
    let [e] = await exposures(t, a)
    assert.equal(e!.status, 'open')
    assert.equal((e!.details as any).rule, 'telnet')
    assert.equal((e!.details as any).port, 23)
    assert.equal(e!.firstSeen.toISOString(), t0.toISOString())
    assert.equal(e!.occurrences, 1)

    const t1 = new Date('2026-12-02T10:00:00.000Z')
    assert.deepEqual(await applyExposures(t.db, [a], null, t1), { created: 0, refreshed: 1, reopened: 0, resolved: 0 })
    ;[e] = await exposures(t, a)
    assert.equal(e!.occurrences, 2)
    assert.equal(e!.lastSeen.toISOString(), t1.toISOString())
    assert.equal(e!.firstSeen.toISOString(), t0.toISOString())

    // the port is checked and the problem is gone: closed with the standard note
    await t.db.update(assets).set({ osInfo: { services: none } }).where(eq(assets.assetId, a))
    const t2 = new Date('2026-12-03T10:00:00.000Z')
    assert.deepEqual(await applyExposures(t.db, [a], [23], t2), { created: 0, refreshed: 0, reopened: 0, resolved: 1 })
    ;[e] = await exposures(t, a)
    assert.equal(e!.status, 'resolved')
    assert.equal(e!.resolvedAt!.toISOString(), t2.toISOString())
    assert.match(e!.resolutionNote!, /No longer seen/)

    // seen again: the same alert is reopened (trigger counts it), not a second one
    await t.db.update(assets).set({ osInfo: { services: TELNET } }).where(eq(assets.assetId, a))
    const t3 = new Date('2026-12-04T10:00:00.000Z')
    assert.deepEqual(await applyExposures(t.db, [a], null, t3), { created: 0, refreshed: 1, reopened: 1, resolved: 0 })
    const all = await exposures(t, a)
    assert.equal(all.length, 1)
    assert.equal(all[0]!.status, 'open')
    assert.equal(all[0]!.resolvedAt, null)
    assert.equal(all[0]!.resolutionNote, null)
    assert.equal(all[0]!.reopenCount, 1)
    assert.ok(all[0]!.reopenedAt)
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); t.close() }
})

test('applyExposures with 150 assets stays inside D1 limits and only touches the listed assets', async () => {
  const t = testDb()
  const errors = catchErrors()
  try {
    const tenantId = await seedTenant(t.db)
    const ids: string[] = []
    for (let i = 0; i < 150; i++) ids.push(await seedAsset(t.db, { tenantId, hostname: `h${i}`, ipAddress: `10.1.${Math.floor(i / 200)}.${i % 200 + 1}`, osInfo: { services: TELNET } }))
    const untouched = await seedAsset(t.db, { tenantId, hostname: 'skip', ipAddress: '10.2.0.1', osInfo: { services: TELNET } })
    const stray = await seedEvent(t.db, { assetId: ids[0]!, eventType: 'exposure', details: {} })   // no rule/port: ignored by the plan
    t.stats.statements = 0
    const r = await applyExposures(t.db, ids, null)
    assert.deepEqual(r, { created: 150, refreshed: 0, reopened: 0, resolved: 0 })
    assert.equal(t.stats.statements, 152, 'two reads plus one insert each')
    assert.equal((await exposures(t, untouched)).length, 0)
    assert.equal((await exposures(t, ids[0]!)).length, 2)
    assert.ok((await exposures(t, ids[0]!)).some((e) => e.eventId === stray))
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); t.close() }
})
