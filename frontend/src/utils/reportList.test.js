import { test } from 'node:test'
import assert from 'node:assert/strict'
import { filterReports } from './reportList.js'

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
