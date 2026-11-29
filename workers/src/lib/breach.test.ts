import { test } from 'node:test'
import assert from 'node:assert/strict'
import { breachDeadlines, harmCriteriaOf, mayDelete, readDpo, type BreachFacts } from './breach'

const AWARE = '2026-12-01T09:00:00Z'
const base = (over: Partial<BreachFacts> = {}): BreachFacts => ({ awareAt: AWARE, sensitive: false, harmCriteria: [], ...over })
const at = (s: string) => new Date(s)

test('any one criterion requires notifying the Commissioner within 72 hours of awareness', () => {
  const b = base({ harmCriteria: ['illegal_use'] })
  assert.equal(breachDeadlines(b, at('2026-12-02T09:00:00Z')).commissioner.state, 'due')
  assert.equal(breachDeadlines(b, at('2026-12-04T09:00:00Z')).commissioner.state, 'due')          // exactly 72 h
  const late = breachDeadlines(b, at('2026-12-04T09:00:01Z'))
  assert.equal(late.commissioner.state, 'overdue')
  assert.equal(late.commissioner.due_at, '2026-12-04T09:00:00.000Z')
  assert.equal(late.overdue, true)
})

test('sensitive data and more than 1,000 people count as criteria from the facts themselves', () => {
  assert.deepEqual(harmCriteriaOf(base({ sensitive: true })), ['sensitive'])
  assert.deepEqual(harmCriteriaOf(base({ peopleAffected: 1001 })), ['scale'])
  assert.deepEqual(harmCriteriaOf(base({ peopleAffected: 1000 })), [])                            // exceeds, not reaches
  assert.deepEqual(harmCriteriaOf(base({ harmCriteria: ['bogus', 'identity_fraud'] })), ['identity_fraud'])
})

test('scale alone: the Commissioner yes, the people affected no (G 8.2)', () => {
  const d = breachDeadlines(base({ peopleAffected: 5000 }), at('2026-12-01T10:00:00Z'))
  assert.equal(d.commissioner.required, true)
  assert.equal(d.subjects.required, false)
  assert.equal(d.subjects.state, 'not_required')
})

test('people affected: within 7 days of the Commissioner notice; waiting until that notice is made', () => {
  const b = base({ sensitive: true })
  assert.equal(breachDeadlines(b, at('2026-12-01T10:00:00Z')).subjects.state, 'waiting')
  const notified = { ...b, commissionerNotifiedAt: '2026-12-02T12:00:00Z' }
  const d = breachDeadlines(notified, at('2026-12-05T00:00:00Z'))
  assert.equal(d.commissioner.state, 'done')
  assert.equal(d.subjects.due_at, '2026-12-09T12:00:00.000Z')
  assert.equal(d.subjects.state, 'due')
  assert.equal(breachDeadlines(notified, at('2026-12-09T12:00:01Z')).subjects.state, 'overdue')
  const told = { ...notified, subjectsNotifiedAt: '2026-12-06T08:00:00Z' }
  const done = breachDeadlines(told, at('2026-12-20T00:00:00Z'))
  assert.equal(done.subjects.state, 'done')
  assert.equal(done.open, false)
})

test('no criterion: nothing to notify, still kept in the register', () => {
  const d = breachDeadlines(base(), at('2026-12-10T00:00:00Z'))
  assert.equal(d.commissioner.state, 'not_required')
  assert.equal(d.open, false)
  assert.equal(d.keep_until, '2028-12-01T09:00:00.000Z')
})

test('a recorded reason for not notifying stops the deadline (G 14.1.5)', () => {
  const d = breachDeadlines(base({ harmCriteria: ['harm_or_loss'], noNoticeReason: 'Data was encrypted and the key not taken' }), at('2026-12-20T00:00:00Z'))
  assert.equal(d.commissioner.state, 'reason_recorded')
  assert.equal(d.overdue, false)
})

test('kept 2 years from the later of the breach and the notification', () => {
  const d = breachDeadlines(base({ occurredAt: '2026-11-28T00:00:00Z', harmCriteria: ['scale'], commissionerNotifiedAt: '2026-12-03T15:00:00Z' }))
  assert.equal(d.keep_until, '2028-12-03T15:00:00.000Z')
  const b = base({ commissionerNotifiedAt: '2026-12-03T15:00:00Z', harmCriteria: ['scale'] })
  assert.equal(mayDelete(b, at('2028-12-03T14:59:59Z')), false)
  assert.equal(mayDelete(b, at('2028-12-03T15:00:00Z')), true)
})

test('the DPO record: appointed with a name, or not required with a reason; anything else is not a record', () => {
  assert.deepEqual(readDpo({ status: 'appointed', name: ' Aisyah ', email: 'dpo@example.my', registered_on: '2026-11-01' }),
    { status: 'appointed', name: 'Aisyah', email: 'dpo@example.my', registered_on: '2026-11-01' })
  assert.deepEqual(readDpo({ status: 'not_required', reason: 'About 300 customers, no monitoring' }), { status: 'not_required', reason: 'About 300 customers, no monitoring' })
  assert.equal(readDpo({ status: 'appointed', name: '' , email: 'x' }), null)
  assert.equal(readDpo({ status: 'not_required', reason: ' ' }), null)
  assert.equal(readDpo(null), null)
})
