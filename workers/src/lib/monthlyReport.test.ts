import { test } from 'node:test'
import assert from 'node:assert/strict'
import { isMonthlyReportDay, monthlyReportName, reportedMonth } from './monthlyReport'

// The nightly job runs at 16:00 UTC = 00:00 the next day in Malaysia
test('the Monthly report day is the 1st in Malaysia, not in UTC', () => {
  assert.equal(isMonthlyReportDay(new Date('2026-11-30T16:00:00Z')), true)    // 1 Dec 00:00 MYT
  assert.equal(isMonthlyReportDay(new Date('2026-12-01T16:00:00Z')), false)   // 2 Dec 00:00 MYT
  assert.equal(isMonthlyReportDay(new Date('2026-12-01T03:00:00Z')), true)    // 1 Dec 11:00 MYT
  assert.equal(isMonthlyReportDay(new Date('2026-11-29T16:00:00Z')), false)   // 30 Nov 00:00 MYT
})

test('the report covers the month that just ended, across a year end', () => {
  assert.equal(reportedMonth(new Date('2026-11-30T16:00:00Z')), '2026-11')
  assert.equal(reportedMonth(new Date('2026-12-31T16:00:00Z')), '2026-12')    // 1 Jan 2027 MYT
  assert.equal(reportedMonth(new Date('2027-01-31T16:00:00Z')), '2027-01')
})

test('one file per tenant and month, under the Monthly reports prefix', () => {
  const name = monthlyReportName(new Date('2026-11-30T16:00:00Z'), '1aa55c9d-0000-4000-8000-000000000000')
  assert.equal(name, 'report_monthly_2026-11_1aa55c9d.pdf')
  assert.ok(`report:${name}`.startsWith('report:report_monthly_'))
})
