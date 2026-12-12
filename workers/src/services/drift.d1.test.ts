// runDriftAudit (services/drift.ts) on D1: raise, bump, auto-resolve, reopen, merge duplicates, unseen devices,
// false-positive suppression, baseline patches and the drift history. Behaviour is that of 1d84635.
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { catchErrors } from '../db/testing/pending'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { assetDrift, assets, events } from '../db/schema.d1'
import { buildBaseline, runDriftAudit, UNSEEN_NOTE } from './drift'

const PENDING_AREAS = [/threat-intel matching failed/]
const HOUR = 3_600_000
const DAY = 24 * HOUR
const ago = (ms: number) => new Date(Date.now() - ms)

type T = ReturnType<typeof testDb>
const baselineOf = (over: Record<string, unknown> = {}) => ({
  ...buildBaseline({ ports: [22], osInfo: null, hostname: 'h', macAddress: null, isInternetFacing: false, deviceType: 'server', portsKnown: true }),
  ...over,
})
async function driftAsset(t: T, tenantId: string, n: number, over: Record<string, unknown> = {}) {
  return seedAsset(t.db, {
    tenantId, hostname: 'h', ipAddress: `10.0.7.${n}`, deviceType: 'server', inMyAssets: true,
    osInfo: { ports: [22, 80] }, baselineState: baselineOf(), lastScanned: ago(HOUR), portsSeenAt: ago(HOUR), ...over,
  } as never)
}
const portEvents = (t: T, assetId: string) => t.db.select().from(events).where(and(eq(events.assetId, assetId), eq(events.eventType, 'port_opened')))
const history = (t: T, assetId: string) => t.db.select().from(assetDrift).where(eq(assetDrift.assetId, assetId))

test('runDriftAudit raises a new port once, bumps it on a newer sighting, resolves it when gone and reopens it when it returns', async () => {
  const t = testDb()
  const errors = catchErrors()
  try {
    const tenantId = await seedTenant(t.db)
    const a = await driftAsset(t, tenantId, 1)
    assert.equal(await runDriftAudit(t.db, tenantId), 1)
    let [e] = await portEvents(t, a)
    assert.equal(e!.status, 'open')
    assert.equal((e!.details as any).port, 80)
    assert.equal(e!.occurrences, 1)
    assert.deepEqual((await history(t, a)).map((h) => [h.field, h.outcome]), [['port', 'alerted']])
    assert.equal((await history(t, a))[0]!.eventId, e!.eventId)

    assert.equal(await runDriftAudit(t.db, tenantId), 0, 'nothing new on the same data')
    ;[e] = await portEvents(t, a)
    assert.equal(e!.occurrences, 1, 're-checking stored data is not a sighting')
    assert.equal((await portEvents(t, a)).length, 1)

    await t.db.update(assets).set({ portsSeenAt: new Date() }).where(eq(assets.assetId, a))
    assert.equal(await runDriftAudit(t.db), 0)
    ;[e] = await portEvents(t, a)
    assert.equal(e!.occurrences, 2, 'a newer active scan is a sighting')

    // the port closes
    await t.db.update(assets).set({ osInfo: { ports: [22] } }).where(eq(assets.assetId, a))
    await runDriftAudit(t.db, tenantId)
    ;[e] = await portEvents(t, a)
    assert.equal(e!.status, 'resolved')
    assert.equal(e!.resolutionNote, 'Auto-resolved: condition no longer detected by drift audit')
    assert.ok(e!.resolvedAt)
    assert.ok((await history(t, a)).some((h) => h.outcome === 'reverted' && h.eventId === e!.eventId))

    // back, seen by a scan after it was resolved: reopened (trigger counts it), no second alert
    await t.db.update(assets).set({ osInfo: { ports: [22, 80] }, portsSeenAt: new Date(Date.now() + 1000) }).where(eq(assets.assetId, a))
    assert.equal(await runDriftAudit(t.db, tenantId), 0)
    const all = await portEvents(t, a)
    assert.equal(all.length, 1)
    assert.equal(all[0]!.status, 'open')
    assert.equal(all[0]!.resolvedAt, null)
    assert.equal(all[0]!.resolutionNote, 'Reopened: the change was detected again')
    assert.equal(all[0]!.reopenCount, 1)
    assert.ok(all[0]!.reopenedAt)
    assert.equal(all[0]!.occurrences, 3)
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); t.close() }
})

test('runDriftAudit merges duplicate open alerts, closes unseen Discovered devices but not My Assets, and honours false positives', async () => {
  const t = testDb()
  const errors = catchErrors()
  try {
    const tenantId = await seedTenant(t.db)
    // duplicates: two open copies of the same condition
    const dup = await driftAsset(t, tenantId, 1)
    const copy = (n: number) => seedEvent(t.db, { assetId: dup, eventType: 'port_opened', severity: 'medium', details: { port: 80, protocol: 'tcp' }, lastSeen: ago(n * HOUR) } as never)
    const [c1, c2] = [await copy(5), await copy(6)]
    await runDriftAudit(t.db, tenantId, [dup])
    const dups = await portEvents(t, dup)
    assert.equal(dups.length, 2)
    assert.deepEqual(dups.map((e) => e.status).sort(), ['open', 'resolved'])
    assert.equal(dups.find((e) => e.status === 'resolved')!.resolutionNote, 'Merged into an identical open alert on the same asset')
    assert.ok([c1, c2].includes(dups.find((e) => e.status === 'resolved')!.eventId))

    // not observed for 200 days: a Discovered device's open alert is closed unreviewed, a My Assets one stays
    const old = { lastScanned: ago(200 * DAY), portsSeenAt: ago(200 * DAY), createdAt: ago(300 * DAY) }
    const gone = await driftAsset(t, tenantId, 2, { inMyAssets: false, ...old })
    const kept = await driftAsset(t, tenantId, 3, { inMyAssets: true, ...old })
    const goneEv = await seedEvent(t.db, { assetId: gone, eventType: 'port_opened', severity: 'medium', details: { port: 80, protocol: 'tcp' } } as never)
    const keptEv = await seedEvent(t.db, { assetId: kept, eventType: 'port_opened', severity: 'medium', details: { port: 80, protocol: 'tcp' } } as never)
    const quiet = await seedEvent(t.db, { assetId: gone, eventType: 'port_opened', severity: 'medium', status: 'in_progress', details: { port: 81, protocol: 'tcp' } } as never)
    await runDriftAudit(t.db, tenantId, [gone, kept])
    const byId = async (id: string) => (await t.db.select().from(events).where(eq(events.eventId, id)))[0]!
    assert.equal((await byId(goneEv)).status, 'resolved')
    assert.equal((await byId(goneEv)).resolutionNote, UNSEEN_NOTE)
    assert.equal((await byId(quiet)).status, 'in_progress', 'someone working on it keeps it')
    assert.equal((await byId(keptEv)).status, 'open', 'My Assets stay open while away')
    assert.equal((await portEvents(t, gone)).length, 2, 'no new alert for an unseen device')

    // false positives: quiet for 180 days, alerting again after
    const recentFp = await driftAsset(t, tenantId, 4)
    const oldFp = await driftAsset(t, tenantId, 5)
    await seedEvent(t.db, { assetId: recentFp, eventType: 'port_opened', severity: 'low', status: 'false_positive', resolvedAt: ago(10 * DAY), details: { port: 80, protocol: 'tcp' } } as never)
    await seedEvent(t.db, { assetId: oldFp, eventType: 'port_opened', severity: 'low', status: 'false_positive', resolvedAt: ago(200 * DAY), details: { port: 80, protocol: 'tcp' } } as never)
    await runDriftAudit(t.db, tenantId, [recentFp, oldFp])
    assert.equal((await portEvents(t, recentFp)).length, 1, 'still suppressed')
    const fresh = await portEvents(t, oldFp)
    assert.equal(fresh.length, 2)
    assert.deepEqual(fresh.map((e) => e.status).sort(), ['false_positive', 'open'])
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); t.close() }
})

test('runDriftAudit merges a baseline patch into baseline_state, keeping its other keys, and closes the alert a rule change made obsolete', async () => {
  const t = testDb()
  const errors = catchErrors()
  try {
    const tenantId = await seedTenant(t.db)
    // a baseline captured under rule 1 of internet_facing, with a stale value
    const old = baselineOf({ is_internet_facing: false, rule_versions: {} })
    const a = await driftAsset(t, tenantId, 1, { baselineState: old, isInternetFacing: true, osInfo: { ports: [22] } })
    const stale = await seedEvent(t.db, { assetId: a, eventType: 'config_change', severity: 'medium', details: { changed_attribute: 'internet_facing', from: false, to: true } } as never)
    await runDriftAudit(t.db, tenantId, [a])
    const row = (await t.db.select().from(assets).where(eq(assets.assetId, a)))[0]!
    const b = row.baselineState as any
    assert.equal(b.is_internet_facing, true)
    assert.deepEqual(b.rule_versions, { internet_facing: 2 })
    assert.deepEqual(b.ports, [22], 'untouched keys survive the merge')
    assert.equal(b.device_type, 'server')
    const ev = (await t.db.select().from(events).where(eq(events.eventId, stale)))[0]!
    assert.equal(ev.status, 'resolved')
    assert.match(ev.resolutionNote!, /detection rule changed/)
    assert.equal((await history(t, a)).length, 0, 'a rule change is not recorded as a change')
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); t.close() }
})

test('runDriftAudit with 150 assetIds and 120 drifting assets stays inside D1 limits', async () => {
  const t = testDb()
  const errors = catchErrors()
  try {
    const tenantId = await seedTenant(t.db)
    assert.equal(await runDriftAudit(t.db, tenantId, []), 0)
    const ids: string[] = []
    for (let i = 0; i < 120; i++) ids.push(await driftAsset(t, tenantId, 1 + (i % 250), { ipAddress: `10.8.${Math.floor(i / 250)}.${(i % 250) + 1}` }))
    const withPad = [...ids, ...Array.from({ length: 30 }, (_, i) => `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`)]
    t.stats.statements = 0
    assert.equal(await runDriftAudit(t.db, undefined, withPad), 120)
    const evs = await t.db.select().from(events).where(eq(events.eventType, 'port_opened'))
    assert.equal(evs.length, 120)
    assert.equal((await t.db.select().from(assetDrift)).length, 120)
    assert.ok(t.stats.statements < 400, `statements: ${t.stats.statements}`)
    assert.deepEqual(errors.unexpected(PENDING_AREAS), [])
  } finally { errors.restore(); t.close() }
})
