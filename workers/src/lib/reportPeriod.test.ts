// lib/reportPeriod.ts: the period each report covers (docs/plans/2026-12-31-reports-split-design.md §5), Malaysia time.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { isReportType, reportPeriod } from './reportPeriod'

test('weekly: the last finished Monday to Sunday week, Malaysia time', () => {
  const p = reportPeriod('weekly', new Date('2026-12-31T04:00:00Z'))   // Thursday 12:00 MYT
  assert.deepEqual([p.start, p.end, p.isoWeek], ['2026-12-20T16:00:00.000Z', '2026-12-27T16:00:00.000Z', '2026-W52'])
  assert.deepEqual([p.prevStart, p.prevEnd], ['2026-12-13T16:00:00.000Z', '2026-12-20T16:00:00.000Z'])
  assert.equal(p.days, 7)
})

test('weekly run at Monday 00:00 MYT covers the week that just ended', () => {
  const p = reportPeriod('weekly', new Date('2026-12-27T16:00:00Z'))
  assert.equal(p.end, '2026-12-27T16:00:00.000Z')
})

test('monthly on 1 January covers December of the year before', () => {
  const p = reportPeriod('monthly', new Date('2026-12-31T16:30:00Z'))   // 1 Jan 2027 00:30 MYT
  assert.deepEqual([p.month, p.start, p.end, p.days], ['2026-12', '2026-11-30T16:00:00.000Z', '2026-12-31T16:00:00.000Z', 31])
  assert.deepEqual([p.prevStart, p.prevEnd], ['2026-10-31T16:00:00.000Z', '2026-11-30T16:00:00.000Z'])
})

test('monthly mid-month covers the last finished month', () => {
  assert.equal(reportPeriod('monthly', new Date('2026-12-15T04:00:00Z')).month, '2026-11')
})

test('executive: the last 30 days against the 30 before', () => {
  const now = new Date('2026-12-31T04:00:00Z'), p = reportPeriod('executive', now)
  assert.deepEqual([p.end, p.days, p.isoWeek, p.month], [now.toISOString(), 30, null, null])
  assert.equal(p.prevEnd, p.start)
  assert.equal(p.start, '2026-12-01T04:00:00.000Z')
})

test('a week that spans two years belongs to the ISO year of its Thursday', () => {
  // 28 Dec 2026 to 3 Jan 2027: its Thursday is 31 Dec, so 2026-W53; 2027-W01 starts on 4 Jan
  const p = reportPeriod('weekly', new Date('2027-01-06T04:00:00Z'))
  assert.deepEqual([p.isoWeek, p.start, p.end], ['2026-W53', '2026-12-27T16:00:00.000Z', '2027-01-03T16:00:00.000Z'])
  assert.equal(reportPeriod('weekly', new Date('2027-01-13T04:00:00Z')).isoWeek, '2027-W01')
})

test('isReportType knows the three types only', () => {
  assert.deepEqual(['executive', 'weekly', 'monthly', 'daily', 3].map(isReportType), [true, true, true, false, false])
})
