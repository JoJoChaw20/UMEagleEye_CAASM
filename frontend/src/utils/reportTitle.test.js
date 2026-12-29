import { test } from 'node:test'
import assert from 'node:assert/strict'
import { isoWeekMonday, rangeText, reportTitle } from './reportTitle.js'

test('a scheduled weekly report reads as its dates, old ISO-week names and new date names alike', () => {
  assert.equal(reportTitle('weekly_2026-W52_e0322546.pdf'), 'Weekly Summary · 21–27 Dec 2026')
  assert.equal(reportTitle('weekly_2026-W51_e0322546.pdf'), 'Weekly Summary · 14–20 Dec 2026')
  assert.equal(reportTitle('weekly_2026-12-21_to_2026-12-27_e0322546.pdf'), 'Weekly Summary · 21–27 Dec 2026')
})

test('weeks across a month or a year end name both ends', () => {
  assert.equal(reportTitle('weekly_2026-12-28_to_2027-01-03_e0322546.pdf'), 'Weekly Summary · 28 Dec 2026 – 3 Jan 2027')
  assert.equal(reportTitle('weekly_2026-W53_e0322546.pdf'), 'Weekly Summary · 28 Dec 2026 – 3 Jan 2027')
  assert.equal(rangeText(new Date('2026-01-26T00:00:00Z'), new Date('2026-02-01T00:00:00Z')), '26 Jan – 1 Feb 2026')
})

test('ISO week 1 is the week with the 4th of January', () => {
  assert.equal(isoWeekMonday(2026, 1).toISOString().slice(0, 10), '2025-12-29')
  assert.equal(isoWeekMonday(2027, 1).toISOString().slice(0, 10), '2027-01-04')
})

test('monthly and hand-made reports, and anything else as it is', () => {
  assert.equal(reportTitle('report_monthly_2026-11_e0322546.pdf'), 'Monthly Report · November 2026')
  assert.match(reportTitle('report_executive_1795339044059.pdf'), /^Executive Briefing · .*2026/)
  assert.equal(reportTitle('something-else.pdf'), 'something-else.pdf')
  assert.equal(reportTitle(undefined), '')
})
