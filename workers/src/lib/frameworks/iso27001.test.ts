import { test } from 'node:test'
import assert from 'node:assert/strict'
import { ISO27001 } from './iso27001'
import { RMIT_ORG } from './rmitOrg'
import { PDPA } from './pdpa'
import { evaluateFramework, type Measures } from './measures'
import { NOW, cleanMeasures as clean } from './testMeasures'

const rowOf = (m: Measures, id: string) => evaluateFramework(ISO27001, m, NOW).rows.find((r) => r.id === id)!

test('a clean organisation: judged rows ok; crypto, logging and network partial; measurement info', () => {
  const partial = new Set(['iso_crypto', 'iso_logging', 'iso_network'])
  for (const row of evaluateFramework(ISO27001, clean(), NOW).rows) {
    const want = row.id === 'iso_measurement' ? 'info' : partial.has(row.id) ? 'partial' : 'ok'
    assert.equal(row.status, want, `${row.id}: ${row.figure}`)
  }
})

test('Needs attention: one problem per row is enough', () => {
  const cases: [string, (m: Measures) => void][] = [
    ['iso_inventory', (m) => { m.assets.computers_with_agent = 4 }],
    ['iso_inventory', (m) => { m.assets.my_assets_no_owner = 1 }],
    ['iso_inventory', (m) => { m.sources.not_seen = 1 }],
    ['iso_classification', (m) => { m.pdpa.suggested = 1 }],
    ['iso_unknown_devices', (m) => { m.new_devices_open = 1 }],
    ['iso_unknown_devices', (m) => { m.sources.not_in_register = 1 }],
    ['iso_disposal', (m) => { m.sources.retired_active = 1 }],
    ['iso_endpoints', (m) => { m.baseline.percent = 90 }],
    ['iso_endpoints', (m) => { m.assets.computers_with_agent = 4 }],
    ['iso_privileged', (m) => { m.baseline.groups.passwords = 80 }],
    ['iso_malware', (m) => { m.baseline.groups.endpoint = 50 }],
    ['iso_vulns', (m) => { m.vulns.exploited_open = 1 }],
    ['iso_vulns', (m) => { m.vulns.unsupported_os = 1 }],
    ['iso_vulns', (m) => { m.fix.overdue = 1 }],
    ['iso_vulns', (m) => { m.networks.not_assessed = [{ subnet: '10.0.0.0/24', last_full_scan_at: null }] }],
    ['iso_software', (m) => { m.sbom.current = 4 }],
    ['iso_crypto', (m) => { m.baseline.groups.disk = 10 }],
    ['iso_logging', (m) => { m.baseline.groups.logging = 10 }],
    ['iso_monitoring', (m) => { m.sightings.open = 1 }],
    ['iso_threat_intel', (m) => { m.feeds[0]!.ok = false }],
    ['iso_incidents', (m) => { m.pdpa.compromise_open = 1; m.pdpa.compromise_unassessed = 1 }],
    ['iso_pii', (m) => { m.pdpa.marked_critical = 1 }],
  ]
  for (const [id, change] of cases) {
    const m = clean()
    change(m)
    assert.equal(rowOf(m, id).status, 'attention', `${id} after ${change}`)
  }
})

test('classification is a person\'s decision: partial while importance is automatic or nothing is marked', () => {
  const m = clean()
  m.assets.my_assets_importance_auto = 4
  assert.equal(rowOf(m, 'iso_classification').status, 'partial')
  assert.equal(rowOf(m, 'iso_classification').figure, '8 of 12 assets in My Assets with an importance level set by a person · 3 systems marked as holding personal data')
  const n = clean()
  n.pdpa.marked = 0
  assert.equal(rowOf(n, 'iso_classification').status, 'partial')
})

test('figures say what they count', () => {
  const m = clean()
  assert.equal(rowOf(m, 'iso_inventory').figure, '20 assets known · 5 of 5 computers report through an agent · 12 of 12 in My Assets have an owner')
  assert.equal(rowOf(m, 'iso_malware').figure, 'Endpoint protection: 100% of checks passed (target 95%)')
  assert.equal(rowOf(m, 'iso_measurement').figure, '100% of alerts resolved within SLA in the last 30 days (6 alerts)')
})

test('coverage: 23 of the 93 Annex A controls, and those only from partial rows counted apart', () => {
  const r = evaluateFramework(ISO27001, clean(), NOW)
  assert.deepEqual(r.coverage, { total: 93, evidenced: 23, partial_only: 5 })   // 8.24, 8.15, 8.17, 8.20, 8.22
  assert.equal(evaluateFramework(RMIT_ORG, clean(), NOW).coverage, null)
})

test('rows: unique ids across all frameworks, cited, linked to a real page, never a compliance claim', () => {
  const ids = [...RMIT_ORG.rows, ...PDPA.rows, ...ISO27001.rows].map((r) => r.id)
  assert.equal(new Set(ids).size, ids.length)
  const pages = ['/inventory', '/alerts', '/alerts/rules', '/sbom', '/threat-intel', '/threat-intel/matches', '/network-map', '/compliance']
  for (const r of ISO27001.rows) {
    assert.ok(r.ref && r.title && r.asks && r.rule, r.id)
    assert.ok(pages.includes(r.link.split('?')[0]!), `${r.id} links to ${r.link}`)
    for (const c of r.controls ?? []) assert.match(c, /^[5-8]\.\d{1,2}$/, `${r.id}: ${c}`)
  }
  const text = JSON.stringify(evaluateFramework(ISO27001, clean(), NOW))
  assert.doesNotMatch(text, /\bcompliant\b|% compliance|\bcertified\b/i)
  assert.match(text, /not a certification or compliance rating/)
  assert.ok(ISO27001.outside.some((o) => /Statement of Applicability/.test(o.title)))
})

// Staging review: "past SLA ·0 computers" (no space), and "Least privilege and accounts — · Passwords and sign-in —"
test('figures are spaced, and a part not judged yet says so in words', () => {
  assert.match(rowOf(clean(), 'iso_vulns').figure, /past SLA · 0 computers on an unsupported OS$/)
  const none = clean()
  none.baseline.groups = {}
  assert.equal(rowOf(none, 'iso_privileged').figure, 'Least privilege and accounts, Passwords and sign-in: no computer judged yet')
  const half = clean()
  delete half.baseline.groups.passwords
  assert.equal(rowOf(half, 'iso_privileged').figure, 'Least privilege and accounts 96% · Passwords and sign-in not judged yet')
  for (const row of evaluateFramework(ISO27001, none, NOW).rows) assert.ok(!/—/.test(row.figure), `${row.id}: ${row.figure}`)
})
