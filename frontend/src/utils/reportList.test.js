import { test } from 'node:test'
import assert from 'node:assert/strict'
import { filterReports, typeCounts } from './reportList.js'

const REPORTS = [
  { filename: 'a.pdf', report_type: 'executive', tenant_id: 't1' },
  { filename: 'b.pdf', report_type: 'weekly', tenant_id: 't1' },
  { filename: 'c.pdf', report_type: 'weekly', tenant_id: 't2' },
  { filename: 'd.pdf', report_type: 'monthly', tenant_id: 't2' },
  { filename: 'e.pdf', report_type: 'executive_summary', tenant_id: 't1' },   // made before the split
]
const names = (rs) => rs.map((r) => r.filename)

test('the list shows the chosen type only; "all" shows every report, older types too', () => {
  assert.deepEqual(names(filterReports(REPORTS, { type: 'weekly' })), ['b.pdf', 'c.pdf'])
  assert.deepEqual(names(filterReports(REPORTS, { type: 'all' })), ['a.pdf', 'b.pdf', 'c.pdf', 'd.pdf', 'e.pdf'])
  assert.deepEqual(names(filterReports(REPORTS, {})), names(REPORTS))
})

test('the organisation and the type filter together', () => {
  assert.deepEqual(names(filterReports(REPORTS, { tenant: 't2', type: 'weekly' })), ['c.pdf'])
  assert.deepEqual(names(filterReports(REPORTS, { tenant: 't1', type: 'all' })), ['a.pdf', 'b.pdf', 'e.pdf'])
})

test('each type tab counts the reports of the chosen organisation', () => {
  assert.deepEqual(typeCounts(REPORTS, 't1'), { all: 3, executive: 1, weekly: 1, monthly: 0 })
  assert.deepEqual(typeCounts(REPORTS, ''), { all: 5, executive: 1, weekly: 2, monthly: 1 })
})
