// services/alertHygiene.ts on D1. The Postgres originals are 1d84635:workers/src/services/alertHygiene.ts: six data-modifying
// CTEs (UPDATE ... RETURNING feeding an audit_logs INSERT) that D1 cannot run; each is now one guarded db.batch.
import test from 'node:test'
import assert from 'node:assert/strict'
import { and, eq, inArray } from 'drizzle-orm'
import { testDb } from '../db/testing/sqliteDb'
import { seedAsset, seedEvent, seedTenant } from '../db/testing/seed'
import { advisories, agents, auditLogs, events, sboms } from '../db/schema.d1'
import {
  NEW_DEVICE_UNSEEN_DAYS, UNSEEN_NOTE, closeOrphanCveAlerts, closeOutOfServiceAlerts, closeReviewedNewDevices, reopenReturnedNewDevices, runAlertHygiene,
} from './alertHygiene'

const DAY = 86_400_000
const ago = (days: number) => new Date(Date.now() - days * DAY)
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

async function world() {
  const t = testDb()
  const tenantId = await seedTenant(t.db)
  const other = await seedTenant(t.db)
  return { t, tenantId, other }
}
const eventOf = async (t: ReturnType<typeof testDb>, id: string) => (await t.db.select().from(events).where(eq(events.eventId, id)))[0]!
const logsOf = (t: ReturnType<typeof testDb>, ids: string[]) =>
  t.db.select().from(auditLogs).where(and(eq(auditLogs.actionType, 'alert_auto'), inArray(auditLogs.targetEntity, ids)))

test('alert hygiene auto-resolves and audit-logs exactly what the Postgres CTEs did (new devices: note precedence, audit row shape)', async () => {
  const { t, tenantId, other } = await world()
  try {
    const mk = (over: Record<string, unknown> = {}) => seedAsset(t.db, { tenantId, hostname: 'h', lastScanned: ago(1), ...over } as never)
    const mine = await mk({ inMyAssets: true, owner: 'Ana' })                 // My Assets wins over the owner
    const owned = await mk({ owner: ' Bob ' })
    const blankOwner = await mk({ owner: '   ' })                             // blank is not an owner: left open
    const hosting = await mk()
    await t.db.insert(agents).values({ tenantId, name: 'a', apiKeyHash: 'x', hostAssetId: hosting })
    const stale = await mk({ lastScanned: ago(NEW_DEVICE_UNSEEN_DAYS + 1) })
    const neverScanned = await mk({ lastScanned: null, createdAt: ago(20) })  // created_at stands in for last_scanned
    const fresh = await mk()
    const foreign = await seedAsset(t.db, { tenantId: other, hostname: 'f', owner: 'Zed' })
    const ev = (assetId: string, over: Record<string, unknown> = {}) => seedEvent(t.db, { assetId, eventType: 'new_device', severity: 'low', ...over } as never)
    const [eMine, eOwned, eBlank, eAgent, eStale, eNever, eFresh, eForeign] = await Promise.all([mine, owned, blankOwner, hosting, stale, neverScanned, fresh, foreign].map((a) => ev(a)))
    const eWorking = await ev(mine, { status: 'in_progress' })                // someone is on it: left alone
    const eCve = await seedEvent(t.db, { assetId: owned, eventType: 'cve_detected', severity: 'high' })   // not a new-device alert

    const n = await closeReviewedNewDevices(t.db, { tenantId })
    assert.equal(n, 5)
    const note = async (id: string) => (await eventOf(t, id)).resolutionNote
    assert.equal(await note(eMine!), 'Auto-resolved: the device was added to My Assets')
    assert.equal(await note(eOwned!), 'Auto-resolved: the device was given an owner')
    assert.equal(await note(eAgent!), 'Auto-resolved: this computer runs an EagleEye agent')
    assert.equal(await note(eStale!), UNSEEN_NOTE)
    assert.equal(await note(eNever!), UNSEEN_NOTE)
    for (const id of [eBlank, eFresh, eForeign, eWorking, eCve]) assert.equal((await eventOf(t, id!)).status, id === eWorking ? 'in_progress' : 'open', 'left alone')
    const done = await eventOf(t, eMine!)
    assert.equal(done.status, 'resolved')
    assert.ok(done.resolvedAt instanceof Date && done.updatedAt instanceof Date)
    assert.equal(done.resolvedBy, null)

    const logs = await logsOf(t, [eMine!, eOwned!, eAgent!, eStale!, eNever!, eBlank!, eFresh!, eForeign!, eWorking!, eCve!])
    assert.equal(logs.length, 5)
    const byTarget = new Map(logs.map((l) => [l.targetEntity, l]))
    for (const [id, text] of [[eMine, 'the device was added to My Assets'], [eOwned, 'the device was given an owner'], [eAgent, 'this computer runs an EagleEye agent'],
      [eStale, `the device has not been seen for ${NEW_DEVICE_UNSEEN_DAYS} days`], [eNever, `the device has not been seen for ${NEW_DEVICE_UNSEEN_DAYS} days`]] as const) {
      const l = byTarget.get(id!)!
      assert.equal(l.userId, null)
      assert.equal(l.tenantId, tenantId)
      assert.deepEqual(l.previousState, { status: 'open' })
      assert.deepEqual(l.newState, { status: 'resolved', note: text })
      assert.equal(l.actorUsername, null)
      assert.match(l.logId, /^[0-9a-f-]{36}$/)
      assert.ok(l.timestamp instanceof Date)
    }
    // the second run finds nothing, and writes nothing
    assert.equal(await closeReviewedNewDevices(t.db, { tenantId }), 0)
    assert.equal((await logsOf(t, [eMine!, eOwned!, eAgent!, eStale!, eNever!])).length, 5)
    // asset scope: only the listed assets
    const lone = await mk({ owner: 'Cy' })
    const eLone = await ev(lone)
    const lone2 = await mk({ owner: 'Di' })
    const eLone2 = await ev(lone2)
    assert.equal(await closeReviewedNewDevices(t.db, { assetIds: [lone] }), 1)
    assert.equal((await eventOf(t, eLone)).status, 'resolved')
    assert.equal((await eventOf(t, eLone2)).status, 'open')
    assert.equal(await closeReviewedNewDevices(t.db, { assetIds: [] }), 0)
  } finally { t.close() }
})

test('orphan CVE alerts (no SBOM) close with the note that says why; an asset with an SBOM keeps them', async () => {
  const { t, tenantId, other } = await world()
  try {
    const noSbom = await seedAsset(t.db, { tenantId, hostname: 'a' })
    const withSbom = await seedAsset(t.db, { tenantId, hostname: 'b' })
    const foreign = await seedAsset(t.db, { tenantId: other, hostname: 'c' })
    await t.db.insert(sboms).values({ assetId: withSbom })
    const modern = await seedEvent(t.db, { assetId: noSbom, details: { package_type: 'deb', package_name: 'x' } })
    const legacy = await seedEvent(t.db, { assetId: noSbom, details: { cve_id: 'CVE-1' }, status: 'in_progress' })
    const nullType = await seedEvent(t.db, { assetId: noSbom, details: { package_type: null } })   // the key exists (jsonb ?), with a null value
    const kept = await seedEvent(t.db, { assetId: withSbom, details: { package_type: 'deb' } })
    const closed = await seedEvent(t.db, { assetId: noSbom, details: {}, status: 'false_positive' })
    const notCve = await seedEvent(t.db, { assetId: noSbom, eventType: 'exposure', details: {} })
    const elsewhere = await seedEvent(t.db, { assetId: foreign, details: {} })
    assert.equal(await closeOrphanCveAlerts(t.db, { tenantId }), 3)
    assert.equal((await eventOf(t, modern)).resolutionNote, 'Auto-resolved: the asset has no SBOM any more, so this CVE can no longer be checked')
    assert.equal((await eventOf(t, nullType)).resolutionNote, 'Auto-resolved: the asset has no SBOM any more, so this CVE can no longer be checked')
    assert.equal((await eventOf(t, legacy)).resolutionNote, 'Auto-resolved: raised by the retired SBOM pipeline (before agent 2.1.0); the asset has no current SBOM')
    for (const id of [modern, legacy, nullType]) assert.equal((await eventOf(t, id)).status, 'resolved')
    for (const id of [kept, notCve, elsewhere]) assert.equal((await eventOf(t, id)).status, 'open')
    assert.equal((await eventOf(t, closed)).status, 'false_positive')
    assert.equal((await t.db.select().from(auditLogs)).length, 0, 'orphan closing wrote no audit row (as before)')
    assert.equal(await closeOrphanCveAlerts(t.db), 1, 'no scope: every tenant')
  } finally { t.close() }
})

test('out-of-service assets close their alerts (not retired_active), log them, and resolve their advisories', async () => {
  const { t, tenantId } = await world()
  try {
    const retired = await seedAsset(t.db, { tenantId, hostname: 'r', lifecycle: 'retired' })
    const lost = await seedAsset(t.db, { tenantId, hostname: 'l', lifecycle: 'lost' })
    const live = await seedAsset(t.db, { tenantId, hostname: 'v', lifecycle: 'in_use' })
    const e1 = await seedEvent(t.db, { assetId: retired, eventType: 'exposure', details: {} })
    const e2 = await seedEvent(t.db, { assetId: lost, eventType: 'cve_detected', status: 'in_progress' })
    const keep = await seedEvent(t.db, { assetId: retired, eventType: 'retired_active', details: {} })
    const done = await seedEvent(t.db, { assetId: retired, eventType: 'exposure', status: 'accepted_risk' })
    const liveEv = await seedEvent(t.db, { assetId: live, eventType: 'exposure' })
    await t.db.insert(advisories).values([{ eventId: e1, summary: 's', recommendedAction: 'r' }, { eventId: liveEv, summary: 's', recommendedAction: 'r' }])
    const n = await closeOutOfServiceAlerts(t.db, { tenantId })
    assert.equal(n, 2)
    assert.equal((await eventOf(t, e1)).resolutionNote, 'Auto-resolved: the asset was marked retired')
    assert.equal((await eventOf(t, e2)).resolutionNote, 'Auto-resolved: the asset was marked lost')
    assert.equal((await eventOf(t, keep)).status, 'open')
    assert.equal((await eventOf(t, done)).status, 'accepted_risk')
    assert.equal((await eventOf(t, liveEv)).status, 'open')
    const logs = await logsOf(t, [e1, e2, keep, done, liveEv])
    assert.equal(logs.length, 2)
    const l1 = logs.find((l) => l.targetEntity === e1)!
    assert.deepEqual([l1.previousState, l1.newState, l1.userId, l1.tenantId], [{ status: 'open' }, { status: 'resolved', note: 'the asset was marked retired' }, null, tenantId])
    const advs = await t.db.select().from(advisories)
    const a1 = advs.find((a) => a.eventId === e1)!
    assert.equal(a1.status, 'resolved')
    assert.ok(a1.resolvedAt instanceof Date)
    assert.equal(advs.find((a) => a.eventId === liveEv)!.status, 'open')
  } finally { t.close() }
})

test('a closed-unreviewed new device alert reopens when the device is seen again, unreviewed (150 asset ids)', async () => {
  const { t, tenantId } = await world()
  try {
    const resolvedAt = ago(5)
    const back = ago(1)
    const mk = (over: Record<string, unknown> = {}) => seedAsset(t.db, { tenantId, hostname: 'h', lastScanned: back, ...over } as never)
    const ok = await mk()
    const wasReviewed = await mk({ inMyAssets: true })
    const gotOwner = await mk({ owner: 'Eve' })
    const blank = await mk({ owner: ' ' })
    const withAgent = await mk()
    await t.db.insert(agents).values({ tenantId, name: 'a', apiKeyHash: 'x', hostAssetId: withAgent })
    const notSeen = await mk({ lastScanned: ago(10) })                          // last seen before it was resolved
    const closedByHand = await mk()
    const ev = (assetId: string, over: Record<string, unknown> = {}) => seedEvent(t.db, { assetId, eventType: 'new_device', status: 'resolved', resolvedAt, resolutionNote: UNSEEN_NOTE, occurrences: 3, ...over } as never)
    const eOk = await ev(ok)
    const eBlank = await ev(blank)
    const others = await Promise.all([wasReviewed, gotOwner, withAgent, notSeen].map((a) => ev(a)))
    const eHand = await ev(closedByHand, { resolutionNote: 'closed by an analyst' })
    const filler: string[] = []
    for (let i = 0; i < 140; i++) filler.push(await mk({ hostname: `f${i}` }))
    const ids = [ok, blank, wasReviewed, gotOwner, withAgent, notSeen, closedByHand, ...filler]
    assert.equal(ids.length, 147)
    assert.equal(await reopenReturnedNewDevices(t.db, []), 0)
    assert.equal(await reopenReturnedNewDevices(t.db, ids), 2)
    for (const id of [eOk, eBlank]) {
      const e = await eventOf(t, id)
      assert.equal(e.status, 'open')
      assert.equal(e.resolvedAt, null)
      assert.equal(e.resolvedBy, null)
      assert.equal(e.occurrences, 4)
      assert.equal(e.resolutionNote, 'Reopened: the device was seen again after it was closed unreviewed')
      assert.ok(e.lastSeen.getTime() > Date.now() - 60_000)
      assert.equal(e.reopenCount, 1, 'the reopen trigger counted it')
      assert.ok(e.reopenedAt instanceof Date)
    }
    for (const id of [...others, eHand]) assert.equal((await eventOf(t, id)).status, 'resolved')
    const logs = await logsOf(t, [eOk, eBlank, ...others, eHand])
    assert.equal(logs.length, 2)
    for (const l of logs) assert.deepEqual([l.previousState, l.newState, l.userId, l.tenantId], [{ status: 'resolved' }, { status: 'open', note: 'the device was seen again after it was closed unreviewed' }, null, tenantId])
  } finally { t.close() }
})

test('runAlertHygiene runs the four steps and resolves the advisories of alerts closed elsewhere (tenant scope and none)', async () => {
  const { t, tenantId, other } = await world()
  try {
    const a = await seedAsset(t.db, { tenantId, hostname: 'a', lifecycle: 'disposed' })
    const b = await seedAsset(t.db, { tenantId, hostname: 'b', owner: 'X' })
    const c = await seedAsset(t.db, { tenantId: other, hostname: 'c', lifecycle: 'lost' })
    const closedByAnalyst = await seedEvent(t.db, { assetId: b, eventType: 'exposure', status: 'resolved', resolvedAt: ago(1), resolutionNote: 'fixed' })
    const otherClosed = await seedEvent(t.db, { assetId: c, eventType: 'exposure', status: 'false_positive' })
    await seedEvent(t.db, { assetId: a, eventType: 'exposure' })
    await seedEvent(t.db, { assetId: b, eventType: 'new_device' })
    await seedEvent(t.db, { assetId: a, eventType: 'cve_detected' })
    await t.db.insert(advisories).values([{ eventId: closedByAnalyst, summary: 's', recommendedAction: 'r', status: 'in_progress' }, { eventId: otherClosed, summary: 's', recommendedAction: 'r' }])
    const r = await runAlertHygiene(t.db, { tenantId })
    assert.deepEqual(r, { cve: 1, newDevices: 1, outOfService: 1, advisories: 0 })
    const advs = await t.db.select().from(advisories)
    assert.equal(advs.find((x) => x.eventId === closedByAnalyst)!.status, 'resolved')
    assert.equal(advs.find((x) => x.eventId === otherClosed)!.status, 'open', 'other tenant untouched by a tenant run')
    const all = await runAlertHygiene(t.db)
    assert.deepEqual(all, { cve: 0, newDevices: 0, outOfService: 0, advisories: 1 })
    assert.equal((await runAlertHygiene(t.db, { assetIds: [b] })).advisories, 0, 'an asset-scoped run leaves advisories to the next sweep')
    assert.match(String((await t.db.select().from(auditLogs))[0]!.timestamp.toISOString()), ISO)
  } finally { t.close() }
})
