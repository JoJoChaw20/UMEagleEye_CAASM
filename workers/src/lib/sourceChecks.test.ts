import { test } from 'node:test'
import assert from 'node:assert/strict'
import { confirmedPercent, lastSeenOf, planRetiredAlert, seenWithin, type LinkedRecord } from './sourceChecks'

const NOW = new Date('2026-11-28T12:00:00Z')
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86400_000)
const rec = (extra: Partial<LinkedRecord>): LinkedRecord => ({
  recordId: 'r1', externalId: '17', integrationId: 'i1', integrationName: 'Snipe-IT asset register', kind: 'snipeit',
  status: 'active', statusLabel: 'Deployed', name: 'LAB-WIN11', assetTag: 'UMEE-0017', owner: 'Jo', url: 'https://a.example.com/hardware/17',
  ...extra,
})

test('last seen is the later of the scan and the agent inventory', () => {
  assert.deepEqual(lastSeenOf(daysAgo(3), daysAgo(1)), daysAgo(1))
  assert.deepEqual(lastSeenOf(null, daysAgo(2).toISOString()), daysAgo(2))
  assert.equal(lastSeenOf(null, null), null)
  assert.equal(seenWithin(daysAgo(7), 7, NOW), true)
  assert.equal(seenWithin(daysAgo(8), 7, NOW), false)
  assert.equal(seenWithin(null, 7, NOW), false)
})

test('a device a tool lists as lost or retired, seen this week, opens one alert', () => {
  const plan = planRetiredAlert([rec({ status: 'retired', statusLabel: 'Archived' })], daysAgo(1), NOW, null, null)
  assert.equal(plan.kind, 'open')
  if (plan.kind !== 'open') return
  assert.equal(plan.details.status, 'retired')
  assert.equal(plan.details.tool, 'Snipe-IT asset register')
  assert.equal(plan.details.record_name, 'LAB-WIN11')
  // lost wins over retired when two tools disagree
  const both = planRetiredAlert([rec({ status: 'retired' }), rec({ recordId: 'r2', status: 'lost', statusLabel: 'Lost/Stolen' })], daysAgo(1), NOW, null, null)
  assert.equal(both.kind === 'open' && both.details.status, 'lost')
})

test('not seen recently: no new alert; an open one stays open (a stolen laptop going quiet is no answer)', () => {
  assert.equal(planRetiredAlert([rec({ status: 'lost' })], daysAgo(20), NOW, null, null).kind, 'none')
  assert.equal(planRetiredAlert([rec({ status: 'lost' })], daysAgo(20), NOW, { eventId: 'e1' }, null).kind, 'update')
})

test('resolved when no tool lists it as retired or lost any more', () => {
  const plan = planRetiredAlert([rec({ status: 'active' })], daysAgo(1), NOW, { eventId: 'e1' }, null)
  assert.equal(plan.kind, 'resolve')
  assert.equal(planRetiredAlert([], daysAgo(1), NOW, { eventId: 'e1' }, null).kind, 'resolve')
  assert.equal(planRetiredAlert([rec({ status: 'active' })], daysAgo(1), NOW, null, null).kind, 'none')
})

test('closed as false positive: quiet for the same record and status, raised again for a new one', () => {
  const closed = { status: 'false_positive', details: { record_id: 'r1', status: 'retired' } }
  assert.equal(planRetiredAlert([rec({ status: 'retired' })], daysAgo(1), NOW, null, closed).kind, 'suppressed')
  assert.equal(planRetiredAlert([rec({ status: 'lost' })], daysAgo(1), NOW, null, closed).kind, 'open')
  assert.equal(planRetiredAlert([rec({ status: 'retired' })], daysAgo(1), NOW, null, { ...closed, status: 'resolved' }).kind, 'open')
})

test('marked retired by a person: an alert only once it is seen after the marking', () => {
  const marked = (at: Date, lifecycle = 'retired') => ({ lifecycle, lifecycleAt: at, assetTag: 'UM-0042', owner: 'Aina' })
  // retired yesterday, last seen two days ago: nothing (it was in use then)
  assert.equal(planRetiredAlert([], daysAgo(2), NOW, null, null, marked(daysAgo(1))).kind, 'none')
  // retired three days ago, seen yesterday: open, named as the Inventory's, not a tool's
  const plan = planRetiredAlert([], daysAgo(1), NOW, null, null, marked(daysAgo(3), 'lost'))
  assert.equal(plan.kind, 'open')
  if (plan.kind !== 'open') return
  assert.equal(plan.details.source, 'inventory')
  assert.equal(plan.details.tool, null)
  assert.equal(plan.details.status_label, 'Lost or stolen')
  assert.equal(plan.details.asset_tag, 'UM-0042')
  // seen after the marking but 10 days ago: too old
  assert.equal(planRetiredAlert([], daysAgo(10), NOW, null, null, marked(daysAgo(20))).kind, 'none')
  // in stock is in service: nothing; back in service resolves an open one
  assert.equal(planRetiredAlert([], daysAgo(1), NOW, null, null, marked(daysAgo(3), 'in_stock')).kind, 'none')
  assert.equal(planRetiredAlert([], daysAgo(1), NOW, { eventId: 'e1' }, null, marked(daysAgo(3), 'in_use')).kind, 'resolve')
  // a register's record wins (it names the tool and the record)
  const both = planRetiredAlert([rec({ status: 'retired' })], daysAgo(1), NOW, null, null, marked(daysAgo(3)))
  assert.equal(both.kind === 'open' && both.details.source, 'register')
  // accepted risk: quiet for that marking, raised again when it is marked anew
  const closed = { status: 'accepted_risk', details: { source: 'inventory', status: 'retired', marked_at: daysAgo(3).toISOString() } }
  assert.equal(planRetiredAlert([], daysAgo(1), NOW, null, closed, marked(daysAgo(3))).kind, 'suppressed')
  assert.equal(planRetiredAlert([], daysAgo(1), NOW, null, closed, marked(daysAgo(2))).kind, 'open')
})

test('confirmed share, rounded down to one decimal', () => {
  assert.equal(confirmedPercent(5, 12), 41.6)
  assert.equal(confirmedPercent(0, 0), null)
  assert.equal(confirmedPercent(3, 3), 100)
})
