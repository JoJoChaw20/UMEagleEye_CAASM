import { test } from 'node:test'
import assert from 'node:assert/strict'
import { filterReports, organisationName, platformTitle, splitReports } from './reportList.js'
import { reportText } from './reportText.js'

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

// The superadmin's page: 1. My reports (platform area, no organisation), 2. Organisation reports
test('the superadmin\'s reports are those of no organisation; the rest are the organisations\'', () => {
  const all = [...REPORTS, { filename: 'p.pdf', report_type: 'weekly', tenant_id: null, scope: 'platform' }, { filename: 'g.pdf', report_type: 'monthly', tenant_id: null }]
  const { mine, orgs } = splitReports(all)
  assert.deepEqual(names(mine), ['p.pdf', 'g.pdf'])
  assert.deepEqual(names(orgs), names(REPORTS))
})

test('a superadmin report is named for what it covers', () => {
  const en = reportText('en'), ms = reportText('ms')
  assert.equal(platformTitle(en, 'weekly', null), `${en.portfolio.name} (${en.typeNames.weekly})`)
  assert.equal(platformTitle(en, 'monthly', 'lh network'), `${en.typeNames.monthly} - lh network`)
  assert.equal(platformTitle(ms, 'executive', null), `${ms.portfolio.name} (${ms.typeNames.executive})`)
})

// The report language (English or Malay): a report kept from before languages were recorded shows under "all" only
test('the list filters by report language too', () => {
  const rs = [{ filename: 'e.pdf', report_type: 'weekly', tenant_id: 't1', language: 'en' }, { filename: 'm.pdf', report_type: 'weekly', tenant_id: 't1', language: 'ms' },
    { filename: 'o.pdf', report_type: 'weekly', tenant_id: 't1' }]
  assert.deepEqual(names(filterReports(rs, { lang: 'ms' })), ['m.pdf'])
  assert.deepEqual(names(filterReports(rs, { lang: 'en', type: 'weekly', tenant: 't1' })), ['e.pdf'])
  assert.deepEqual(names(filterReports(rs, { lang: 'all' })), ['e.pdf', 'm.pdf', 'o.pdf'])
  assert.deepEqual(names(filterReports(rs, {})), ['e.pdf', 'm.pdf', 'o.pdf'])
})

test('an organisation report is named by its organisation; one whose organisation was deleted says so', () => {
  const names = { a: 'lab network', b: 'lh network' }
  assert.equal(organisationName(names, 'a'), 'lab network')
  assert.equal(organisationName(names, 'gone'), 'Deleted organisation')
  assert.equal(organisationName(null, 'a'), '…', 'the names are still loading')
})
