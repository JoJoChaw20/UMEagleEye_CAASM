import { test } from 'node:test'
import assert from 'node:assert/strict'
import { RMIT_ORG } from './rmitOrg'
import { evaluateFramework, type Measures } from './measures'

const NOW = new Date('2026-11-29T08:00:00Z')

/** An organisation with nothing to flag: every judged row should be ok. */
function clean(): Measures {
  return {
    generated_at: NOW.toISOString(),
    assets: { total: 20, computers: 5, computers_with_agent: 5, my_assets: 12, my_assets_no_owner: 0 },
    sources: { tools: 2, confirmed: 8, confirmed_percent: 40, listed_only: 3, not_seen: 0, not_in_register: 0, retired_active: 0 },
    new_devices_open: 0,
    baseline: { percent: 96.2, assessed: 5, at_target: 5, target: 95, weakest: { title: 'Passwords and sign-in', paras: '10.53', percent: 90 } },
    vulns: { open_cve_alerts: 4, exploited_open: 0, unsupported_os: 0 },
    fix: { overdue: 0, due_7d: 2, on_time_pct: 100, on_time_resolved: 6, time_to_resolve: [] },
    sbom: { computers: 5, current: 5 },
    networks: { active: 2, mapped_by_network_agent: 1, not_assessed: [] },
    feeds: ['MyCERT', 'CISA KEV', 'ThreatFox'].map((source) => ({ source, ok: true, last_ok_at: '2026-11-28T22:10:00Z' })),
    sightings: { open: 0, host_agents: 5, agents_on: 5 },
    monthly_report: { last_at: '2026-11-01T00:05:00Z' },
  }
}
const rowOf = (m: Measures, id: string) => evaluateFramework(RMIT_ORG, m, NOW).rows.find((r) => r.id === id)!

test('a clean organisation: judged rows ok, the blueprint partial, time to respond shown only', () => {
  const r = evaluateFramework(RMIT_ORG, clean(), NOW)
  for (const row of r.rows) {
    const want = row.id === 'network_blueprint' ? 'partial' : row.id === 'time_to_respond' ? 'info' : 'ok'
    assert.equal(row.status, want, `${row.id}: ${row.figure}`)
  }
  assert.equal(r.counts.attention, 0)
  assert.equal(r.counts.ok + r.counts.partial + r.counts.info, r.rows.length)
})

test('each figure says what it counts', () => {
  const m = clean()
  assert.equal(rowOf(m, 'inventory').figure, '20 assets known · 5 of 5 computers report through an agent')
  assert.equal(rowOf(m, 'owners').figure, '12 of 12 assets in My Assets have an owner')
  assert.equal(rowOf(m, 'baseline').figure, '96.2% of checks passed (target 95%) · 5 of 5 computers at target')
  assert.match(rowOf(m, 'baseline').detail!, /Weakest requirement: Passwords and sign-in \(RMiT 10\.53\), 90%/)
  assert.equal(rowOf(m, 'vulnerability_assessment').figure, '2 of 2 networks fully scanned in the last 90 days')
  assert.equal(rowOf(m, 'threat_intel').figure, 'MyCERT, CISA KEV, ThreatFox: all current')
  const late = clean(); late.feeds[0]!.ok = false
  assert.equal(rowOf(late, 'threat_intel').figure, 'MyCERT not current; CISA KEV, ThreatFox current')
  for (const f of late.feeds) f.last_ok_at = null
  assert.equal(rowOf(late, 'threat_intel').figure, 'No source loaded in the last 36 hours')
  assert.equal(rowOf(m, 'monthly_report').figure, 'Last Monthly report 28 days ago')
  m.fix.time_to_resolve = [
    { type: 'cve_detected', resolved: 40, median_hours: 200, reliable: true },
    { type: 'cti_match', resolved: 12, median_hours: 25, reliable: true },
    { type: 'exposure', resolved: 3, median_hours: 5, reliable: false },
  ]
  assert.equal(rowOf(m, 'time_to_respond').figure, 'vulnerable packages: 8 days · threat-intel matches: 25 h')
})

test('Needs attention: one problem per row is enough', () => {
  const cases: [string, (m: Measures) => void][] = [
    ['inventory', (m) => { m.assets.computers_with_agent = 4 }],
    ['inventory', (m) => { m.sources.not_seen = 1 }],
    ['owners', (m) => { m.assets.my_assets_no_owner = 1 }],
    ['shadow_it', (m) => { m.new_devices_open = 1 }],
    ['shadow_it', (m) => { m.sources.not_in_register = 1 }],
    ['disposal', (m) => { m.sources.retired_active = 1 }],
    ['baseline', (m) => { m.baseline.percent = 94.9 }],
    ['known_flaws', (m) => { m.vulns.exploited_open = 1 }],
    ['known_flaws', (m) => { m.vulns.unsupported_os = 1 }],
    ['patch_turnaround', (m) => { m.fix.overdue = 1 }],
    ['sbom', (m) => { m.sbom.current = 4 }],
    ['threat_intel', (m) => { m.feeds[0]!.ok = false }],
    ['threat_intel', (m) => { m.feeds[2]!.last_ok_at = '2026-11-27T19:00:00Z' }],       // 37 h old
    ['endpoint_monitoring', (m) => { m.sightings.open = 1 }],
    ['vulnerability_assessment', (m) => { m.networks.not_assessed = [{ subnet: '10.0.5.0/24', last_full_scan_at: null }] }],
    ['monthly_report', (m) => { m.monthly_report.last_at = '2026-10-28T08:00:00Z' }],   // 32 days
    ['monthly_report', (m) => { m.monthly_report.last_at = null }],
  ]
  for (const [id, change] of cases) {
    const m = clean()
    change(m)
    assert.equal(rowOf(m, id).status, 'attention', `${id} after ${change}`)
  }
})

test('the edges: 36 hours and 31 days still count as current, the target itself is at target', () => {
  const m = clean()
  m.feeds[1]!.last_ok_at = '2026-11-27T20:00:00Z'          // exactly 36 h
  m.monthly_report.last_at = '2026-10-29T08:00:00Z'        // exactly 31 days
  m.baseline.percent = 95
  assert.equal(rowOf(m, 'threat_intel').status, 'ok')
  assert.equal(rowOf(m, 'monthly_report').status, 'ok')
  assert.equal(rowOf(m, 'baseline').status, 'ok')
})

test('Partial where UMEagleEye lacks the evidence, never ok', () => {
  const m = clean()
  m.sources = { tools: 0, confirmed: 0, confirmed_percent: null, listed_only: 0, not_seen: 0, not_in_register: 0, retired_active: 0 }
  m.baseline = { percent: null, assessed: 0, at_target: 0, target: 95, weakest: null }
  m.sightings = { open: 0, host_agents: 5, agents_on: 3 }
  m.sbom = { computers: 0, current: 0 }
  m.networks = { active: 0, mapped_by_network_agent: 0, not_assessed: [] }
  assert.equal(rowOf(m, 'disposal').status, 'partial')
  assert.equal(rowOf(m, 'baseline').status, 'partial')
  assert.equal(rowOf(m, 'endpoint_monitoring').status, 'partial')
  assert.match(rowOf(m, 'endpoint_monitoring').detail!, /on for 3 of 5 computer agents/)
  assert.equal(rowOf(m, 'sbom').status, 'partial')
  assert.equal(rowOf(m, 'vulnerability_assessment').status, 'partial')
  assert.match(rowOf(m, 'shadow_it').detail!, /Connect an asset register/)
})

test('unscanned networks are named, five at most', () => {
  const m = clean()
  m.networks.active = 8
  m.networks.not_assessed = Array.from({ length: 7 }, (_, i) => ({ subnet: `10.0.${i}.0/24`, last_full_scan_at: null }))
  const row = rowOf(m, 'vulnerability_assessment')
  assert.equal(row.figure, '1 of 8 networks fully scanned in the last 90 days')
  assert.equal(row.detail, 'Not scanned: 10.0.0.0/24, 10.0.1.0/24, 10.0.2.0/24, 10.0.3.0/24, 10.0.4.0/24 and 2 more')
})

test('rows: unique ids, cited and paraphrased, linked to a real page, and never a compliance claim', () => {
  const pages = ['/inventory', '/alerts', '/sbom', '/network-map', '/threat-intel', '/threat-intel/matches', '/discovery', '/reports']
  const ids = RMIT_ORG.rows.map((r) => r.id)
  assert.equal(new Set(ids).size, ids.length)
  for (const r of RMIT_ORG.rows) {
    assert.ok(r.ref && r.title && r.asks && r.rule, r.id)
    assert.ok(pages.includes(r.link.split('?')[0]!), `${r.id} links to ${r.link}`)
  }
  const text = JSON.stringify(evaluateFramework(RMIT_ORG, clean(), NOW))
  assert.doesNotMatch(text, /\bcompliant\b|% compliance/i)
  assert.ok(RMIT_ORG.outside.length >= 8)
})
