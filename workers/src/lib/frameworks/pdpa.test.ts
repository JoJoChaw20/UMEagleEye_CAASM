import { test } from 'node:test'
import assert from 'node:assert/strict'
import { PDPA } from './pdpa'
import { evaluateFramework, type Measures } from './measures'
import { NOW, cleanMeasures as clean } from './testMeasures'

const rowOf = (m: Measures, id: string) => evaluateFramework(PDPA, m, NOW).rows.find((r) => r.id === id)!

test('USB storage: ok when every reporting computer controls it, partial (never attention) when some allow it', () => {
  const m = clean()
  assert.equal(rowOf(m, 'removable_media').status, 'ok')
  assert.equal(rowOf(m, 'removable_media').figure, '5 of 5 computers control USB storage (3 block copying, 2 only to encrypted drives) · 0 allow it')
  m.pdpa.removable = { computers: 5, blocked: 1, read_only: 0, encryption_required: 0, allowed: 3, unknown: 1 }
  assert.equal(rowOf(m, 'removable_media').status, 'partial')
  assert.match(rowOf(m, 'removable_media').figure, /^1 of 4 computers control USB storage .* 3 allow it$/)
  m.pdpa.removable = { computers: 2, blocked: 0, read_only: 0, encryption_required: 0, allowed: 0, unknown: 2 }
  assert.equal(rowOf(m, 'removable_media').figure, 'Not reported yet')
})

test('a clean organisation: judged rows ok; access records and retention partial', () => {
  const partial = new Set(['access_records', 'retention'])
  for (const row of evaluateFramework(PDPA, clean(), NOW).rows) {
    assert.equal(row.status, partial.has(row.id) ? 'partial' : 'ok', `${row.id}: ${row.figure}`)
  }
})

test('each figure says what it counts', () => {
  const m = clean()
  assert.equal(rowOf(m, 'personal_data_systems').figure, '3 systems marked as holding personal data (1 sensitive)')
  assert.equal(rowOf(m, 'malware').figure, 'Endpoint protection: 100% of checks passed (target 95%)')
  assert.equal(rowOf(m, 'beyond_standard').figure, 'Patches 100% · Disk encryption 100% · Passwords 95%')
  assert.equal(rowOf(m, 'dpo').figure, 'DPO: Aisyah Rahman')
  assert.equal(rowOf(m, 'dpo').detail, 'Registered with the Commissioner on 2026-10-01')
  assert.equal(rowOf(m, 'breach_readiness').detail, 'Breach register: 1 entry, 0 with a notice due')
})

test('Needs attention: one problem per row is enough', () => {
  const cases: [string, (m: Measures) => void][] = [
    ['personal_data_systems', (m) => { m.pdpa.suggested = 2 }],
    ['marked_security', (m) => { m.pdpa.marked_exploited = 1 }],
    ['marked_security', (m) => { m.pdpa.marked_critical = 1 }],
    ['marked_security', (m) => { m.pdpa.marked_overdue = 1 }],
    ['marked_security', (m) => { m.pdpa.marked_below_target = 1 }],
    ['marked_exposed', (m) => { m.pdpa.marked_internet_facing = 1 }],
    ['marked_exposed', (m) => { m.pdpa.marked_exposure_alerts = 1 }],
    ['malware', (m) => { m.baseline.groups.endpoint = 80 }],
    ['access_control', (m) => { m.baseline.groups.privilege = 94.9 }],
    ['access_records', (m) => { m.baseline.groups.logging = 60 }],
    ['beyond_standard', (m) => { m.baseline.groups.disk = 0 }],
    ['breach_readiness', (m) => { m.pdpa.compromise_open = 1; m.pdpa.compromise_unassessed = 1 }],
    ['breach_readiness', (m) => { m.pdpa.breaches_open = 1; m.pdpa.breaches_overdue = 1 }],
    ['retention', (m) => { m.pdpa.marked_retired_active = 1 }],
    ['retention', (m) => { m.pdpa.marked_unseen_30d = 1 }],
  ]
  for (const [id, change] of cases) {
    const m = clean()
    change(m)
    assert.equal(rowOf(m, id).status, 'attention', `${id} after ${change}`)
  }
})

test('an open compromise already assessed in the register is not flagged again', () => {
  const m = clean()
  m.pdpa.compromise_open = 2
  m.pdpa.compromise_on_marked = 1
  assert.equal(rowOf(m, 'breach_readiness').status, 'ok')
  assert.equal(rowOf(m, 'breach_readiness').figure, '2 possible compromises open (1 on marked systems) · 0 not assessed')
})

test('nothing marked yet: partial, never ok, with how to start', () => {
  const m = clean()
  m.pdpa = { ...m.pdpa, marked: 0, sensitive: 0, marked_assessed: 0 }
  for (const id of ['personal_data_systems', 'marked_security', 'marked_exposed', 'retention']) assert.equal(rowOf(m, id).status, 'partial', id)
  assert.match(rowOf(m, 'personal_data_systems').detail!, /Mark the systems/)
})

test('the DPO: not recorded is partial; not required needs its reason', () => {
  const m = clean()
  m.pdpa.dpo = null
  assert.equal(rowOf(m, 'dpo').status, 'partial')
  m.pdpa.dpo = { status: 'not_required', reason: 'About 300 customers, no monitoring' }
  assert.equal(rowOf(m, 'dpo').status, 'ok')
  assert.equal(rowOf(m, 'dpo').detail, 'About 300 customers, no monitoring')
})

test('rows: unique ids, cited, linked to a real page, never a compliance claim, and the Standard\'s gaps said plainly', () => {
  const pages = ['/inventory', '/alerts', '/frameworks']
  const ids = PDPA.rows.map((r) => r.id)
  assert.equal(new Set(ids).size, ids.length)
  for (const r of PDPA.rows) {
    assert.ok(r.ref && r.title && r.asks && r.rule, r.id)
    assert.ok(pages.includes(r.link.split('?')[0]!), `${r.id} links to ${r.link}`)
  }
  const text = JSON.stringify(evaluateFramework(PDPA, clean(), NOW))
  assert.doesNotMatch(text, /\bcompliant\b|% compliance/i)
  assert.match(text, /not legal advice/)
  assert.equal(PDPA.rows.find((r) => r.id === 'beyond_standard')!.ref, 'PDPA s.9 (beyond the 2015 Standard)')
  assert.ok(PDPA.outside.some((o) => /Backup/.test(o.title)))
})
