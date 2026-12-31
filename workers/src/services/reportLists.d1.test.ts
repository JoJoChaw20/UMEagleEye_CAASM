// services/reportLists.ts: the reports' named lists equal the Alerts page's lists, and name handlers by username only
// (docs/plans/2026-12-31-reports-split-design.md §6, §13.7).
import test from 'node:test'
import assert from 'node:assert/strict'
import { DEVICE_OWNER, seedReportWorld } from '../db/testing/reportWorld'
import { reportState } from './reportState'
import { actNowList, dueSoon, hotspots, longestLate, pastSlaByOwner, topRisks } from './reportLists'

test('act now equals the Alerts P1 and P2 lists, in the same order', async () => {
  const w = await seedReportWorld()
  try {
    const list = await actNowList(w.t.db, w.tenantId, 'en')
    const alerts = await w.json('/events?status=open&tier_max=2&sort=priority&page_size=50')
    assert.deepEqual(list.map(r => r.asset), alerts.items.map((a: any) => a.asset_hostname))
    assert.deepEqual(list.map(r => r.tier), [1, 2])
    assert.equal(list[1]!.handler, 'alice')
    assert.equal(list[0]!.handler, null)
    assert.match(list[1]!.action, /openssl/)
    assert.deepEqual((await topRisks(w.t.db, w.tenantId, 'en', 1)).map(r => r.tier), [1])
  } finally { w.t.close() }
})

test('late by owner adds up to the fixes past SLA, unassigned first', async () => {
  const w = await seedReportWorld()
  try {
    const rows = await pastSlaByOwner(w.t.db, w.tenantId)
    const s = await reportState(w.t.db, w.tenantId)
    assert.equal(rows.reduce((n, r) => n + r.late, 0), s.fixes_past_sla)
    assert.equal(rows[0]!.handler, null)
    assert.deepEqual(rows.map(r => [r.handler, r.late, r.p1, r.p3]), [[null, 2, 1, 1], ['alice', 2, 0, 2]])
    assert.ok(rows[1]!.oldest_days >= 9)        // alice's oldest: due 10 days ago
    const longest = await longestLate(w.t.db, w.tenantId, 'en')
    assert.equal(longest.length, 4)              // fixes only: the late review is not listed
    assert.ok(longest[0]!.days_late! >= longest[3]!.days_late!)
  } finally { w.t.close() }
})

// A deleted user's alerts lose their assignee (the foreign key sets it to null): they are no one's, and the "no one yet"
// row is right. A deactivated user keeps them and cannot act on them: the lists mark that handler as inactive.
test('a deactivated handler is marked inactive in every list that names handlers', async () => {
  const w = await seedReportWorld()
  try {
    w.t.raw.exec(`UPDATE users SET is_active = 0 WHERE user_id = '${w.alice}'`)
    const act = await actNowList(w.t.db, w.tenantId, 'en')
    assert.deepEqual(act.map(r => [r.handler, r.handler_inactive]), [[null, false], ['alice', true]])
    const owners = await pastSlaByOwner(w.t.db, w.tenantId)
    assert.deepEqual(owners.map(r => [r.handler, r.handler_inactive]), [[null, false], ['alice', true]])
    assert.ok((await longestLate(w.t.db, w.tenantId, 'en')).some(r => r.handler === 'alice' && r.handler_inactive))
  } finally { w.t.close() }
})

test('handlers are usernames, never the device owner or an email', async () => {
  const w = await seedReportWorld()
  try {
    const text = JSON.stringify([
      await actNowList(w.t.db, w.tenantId, 'en'), await pastSlaByOwner(w.t.db, w.tenantId),
      await longestLate(w.t.db, w.tenantId, 'en'), await dueSoon(w.t.db, w.tenantId, 'en'), await hotspots(w.t.db, w.tenantId, 5),
    ])
    assert.ok(!text.includes(DEVICE_OWNER))
    assert.ok(!text.includes('@'))
    assert.ok(text.includes('"alice"'))
  } finally { w.t.close() }
})

test('due soon count equals the Alerts due-in-7-days view', async () => {
  const w = await seedReportWorld()
  try {
    const d = await dueSoon(w.t.db, w.tenantId, 'en')
    assert.equal(d.count, (await w.json('/events?status=open&due=7d&page_size=1')).total)
    assert.ok(d.count >= 1)
    assert.equal(d.items.length, d.count)
  } finally { w.t.close() }
})

test('hotspots rank devices by critical threats, then fixes, with handlers counted', async () => {
  const w = await seedReportWorld()
  try {
    const h = await hotspots(w.t.db, w.tenantId, 5)
    assert.deepEqual(h.map(x => x.asset), ['srv-01', 'pc-01'])
    assert.deepEqual([h[0]!.critical_threats, h[0]!.fixes, h[0]!.internet_facing], [1, 3, true])
    assert.deepEqual([h[1]!.critical_threats, h[1]!.fixes, h[1]!.handlers, h[1]!.unassigned], [1, 3, 1, 1])
  } finally { w.t.close() }
})
