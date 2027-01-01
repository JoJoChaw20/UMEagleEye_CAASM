import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  CONTRACT_RULE, CONTRACT_GUIDE, addDays, canRequestExtension, contractLabel, extensionStatusText, nextYear, contractNotice, contractStage, deletionText, deletionWaitEnds, deactivatedLong,
  isContractDate, malaysiaDate, malaysiaMidnightIso,
} from './tenantContract.js'

test('the rule: 30 days notice, 30 days grace, suspended on day 30, deleted on day 90, 30 days wait for a manual delete', () => {
  assert.deepEqual(CONTRACT_RULE, { noticeDays: 30, graceDays: 30, deleteAfterDays: 90, deletionWaitDays: 30, deactivatedFlagDays: 90 })
})

test('dates are Malaysia calendar days', () => {
  assert.equal(malaysiaDate(new Date('2026-12-31T16:30:00Z')), '2027-01-01', 'past midnight in Malaysia')
  assert.equal(malaysiaDate(new Date('2026-12-31T15:59:00Z')), '2026-12-31')
  assert.equal(addDays('2026-12-31', 1), '2027-01-01')
  assert.equal(addDays('2027-03-01', -1), '2027-02-28')
  assert.equal(malaysiaMidnightIso('2027-01-01'), '2026-12-31T16:00:00.000Z')
  assert.equal(isContractDate('2027-02-28'), true)
  assert.equal(isContractDate('2027-02-30'), false)
  assert.equal(isContractDate('27-02-28'), false)
  assert.equal(isContractDate(''), false)
})

test('the stage of a contract on a given day', () => {
  const end = '2027-06-30'
  const s = (today) => contractStage(end, today)
  assert.deepEqual(contractStage(null, '2027-01-01'), { stage: 'open' }, 'no end date: nothing happens by itself')
  assert.equal(s('2027-05-30').stage, 'active')
  assert.deepEqual(s('2027-05-31'), { stage: 'ending', end, suspendOn: '2027-07-30', deleteOn: '2027-09-28', daysLeft: 30 })
  assert.equal(s('2027-06-30').stage, 'ending', 'the last day is still in the contract')
  assert.equal(s('2027-06-30').daysLeft, 0)
  assert.deepEqual([s('2027-07-01').stage, s('2027-07-01').daysLeft], ['grace', 29], 'days until it is suspended')
  assert.equal(s('2027-07-29').stage, 'grace')
  assert.deepEqual([s('2027-07-30').stage, s('2027-07-30').daysLeft], ['suspended', 60], 'day 30: suspended; days until deletion')
  assert.equal(s('2027-09-27').stage, 'suspended')
  assert.equal(s('2027-09-28').stage, 'deleting', 'day 90: its deletion is due')
})

test('what a tenant\'s users are told, and when', () => {
  const end = '2027-06-30'
  assert.equal(contractNotice(contractStage(end, '2027-05-01')), null, 'nothing while the contract runs')
  assert.equal(contractNotice(contractStage(null, '2027-05-01')), null)
  assert.match(contractNotice(contractStage(end, '2027-06-20')), /contract ends on 30 Jun 2027 \(in 10 days\)/)
  assert.match(contractNotice(contractStage(end, '2027-06-30')), /contract ends today/)
  const grace = contractNotice(contractStage(end, '2027-07-10'))
  assert.match(grace, /ended on 30 Jun 2027/)
  assert.match(grace, /suspended on 30 Jul 2027/)
  assert.match(grace, /deleted on 28 Sep 2027/)
  assert.match(grace, /Download the reports you need/)
})

test('the guide names the same numbers as the rule', () => {
  const text = CONTRACT_GUIDE.map((g) => `${g.title} ${g.body}`).join(' ')
  for (const n of ['30 days before', '30 days after', '90 days after', '30-day wait']) assert.match(text, new RegExp(n), n)
  assert.match(text, /PDPA/)
})

test('a manual deletion falls due 30 days after it is asked for; a tenant deactivated 90 days or more is flagged', () => {
  assert.equal(deletionWaitEnds(new Date('2027-01-01T03:00:00Z')).toISOString(), '2027-01-31T03:00:00.000Z')
  const now = new Date('2027-04-01T00:00:00Z')
  assert.equal(deactivatedLong('2027-01-01T00:00:00Z', now), true)
  assert.equal(deactivatedLong('2027-01-02T00:00:00Z', now), false)
  assert.equal(deactivatedLong(null, now), false)
})

test('the Tenants page names each stage in a few words', () => {
  const end = '2027-06-30'
  const at = (today) => contractLabel(contractStage(end, today))
  assert.deepEqual(contractLabel(contractStage(null, '2027-01-01')), { text: 'No end date', tone: 'none' })
  assert.deepEqual(at('2027-01-01'), { text: 'Until 30 Jun 2027', tone: 'ok' })
  assert.deepEqual(at('2027-06-29'), { text: 'Ends in 1 day (30 Jun 2027)', tone: 'warn' })
  assert.deepEqual(at('2027-06-30'), { text: 'Ends today', tone: 'warn' })
  assert.deepEqual(at('2027-07-01'), { text: 'Ended 30 Jun 2027, grace until 29 Jul 2027', tone: 'warn' })
  assert.deepEqual(at('2027-07-30'), { text: 'Suspended by contract; data deleted on 28 Sep 2027', tone: 'bad' })
  assert.equal(at('2027-09-28').tone, 'bad')
  // a deletion due at 16:00 UTC is the next Malaysia day
  assert.equal(deletionText('2027-01-30T16:00:00.000Z'), 'Deletes on 31 Jan 2027')
  assert.equal(deletionText(null), null)
  assert.equal(deletionText('nonsense'), null)
})

test('an extension can be asked for while the contract runs or is in its grace; a year later by default', () => {
  const end = '2027-06-30'
  assert.equal(canRequestExtension(contractStage(end, '2027-01-01')), true)
  assert.equal(canRequestExtension(contractStage(end, '2027-06-20')), true)
  assert.equal(canRequestExtension(contractStage(end, '2027-07-10')), true, 'grace')
  assert.equal(canRequestExtension(contractStage(end, '2027-07-30')), false, 'suspended: nobody can sign in')
  assert.equal(canRequestExtension(contractStage(null, '2027-01-01')), false, 'no end date')
  assert.equal(nextYear('2027-06-30'), '2028-06-30')
  assert.equal(nextYear('2028-02-29'), '2029-02-28')
  assert.equal(extensionStatusText({ status: 'open', requested_end: '2028-06-30' }), 'Waiting for the platform administrator: asked for 30 Jun 2028')
  assert.equal(extensionStatusText({ status: 'approved', requested_end: '2028-06-30', approved_end: '2027-12-31' }), 'Approved: the last day is now 31 Dec 2027')
  assert.equal(extensionStatusText({ status: 'declined' }), 'Declined')
  assert.equal(extensionStatusText(null), null)
})
