import test from 'node:test'
import assert from 'node:assert/strict'
import { extractAdvisory, extractAgent, extractAsset, extractEvent, extractScan, safeDelta } from './extract'
import { containsSecret } from './redact'
import { SLA_DEFAULTS, rankScore } from '../lib/alertRank'

const T = '11111111-1111-1111-1111-111111111111'

test('an agent key hash never reaches the graph', () => {
  const d = extractAgent({ agent_id: 'a1', tenant_id: T, name: 'n', kind: 'host', status: 'online', api_key_hash: 'HASHVALUE', config: { secret: 'x' } })
  assert.ok(!JSON.stringify(d).includes('HASHVALUE'))
  assert.ok(!JSON.stringify(d).includes('secret'))
})

test('a row with no tenant produces nothing', () => {
  assert.deepEqual(extractAsset({ asset_id: 'a', tenant_id: null, ip_address: '10.0.0.1' }).nodes, [])
  assert.deepEqual(extractEvent({ event_id: 'e', tenant_id: null }).nodes, [])
})

test('an advisory takes the tenant of its alert asset', () => {
  const d = extractAdvisory({ advisory_id: 'abcdef1234', tenant_id: T, event_id: 'e1', asset_id: 'x', summary: 's', recommended_action: 'r', status: 'open', severity: 'high', event_type: 'cve_detected', hostname: 'h', ip_address: '10.0.0.1' })
  assert.equal(d.nodes[0].tenantId, T)
  assert.equal(d.nodes[0].props.active, true)
  assert.equal(d.nodes[0].props.shortId, 'abcdef12')
})

test('a CVE node is keyed per tenant', () => {
  const d = extractEvent({ event_id: 'e', tenant_id: T, asset_id: 'x', event_type: 'cve_detected', severity: 'high', status: 'open', ip_address: '10.0.0.1', timestamp: '2026-01-01T00:00:00Z', details: { cve_id: 'cve-2024-1234' } })
  assert.ok(d.nodes.some(n => n.key === `cve:${T}:CVE-2024-1234`))
})

test('an SBOM package alert links to each of its top CVEs, with their CVSS', () => {
  const d = extractEvent({ event_id: 'e', tenant_id: T, asset_id: 'x', event_type: 'cve_detected', severity: 'high', status: 'open', ip_address: '10.0.0.1', timestamp: '2026-01-01T00:00:00Z',
    details: { shape: 'package', package_name: 'lodash', package_version: '4.17.15', cve_count: 3, kev_count: 1, fix_to: '4.17.21',
      top_cves: [{ id: 'CVE-2021-23337', cvss: 7.2, kev: true }, { id: 'cve-2020-8203', cvss: 7.4 }, { id: 'GHSA-xxxx' }] } })
  const cveNodes = d.nodes.filter(n => n.key.startsWith(`cve:${T}:`)).map(n => n.key)
  assert.deepEqual(cveNodes, [`cve:${T}:CVE-2021-23337`, `cve:${T}:CVE-2020-8203`])     // a GHSA id is not a CVE node
  assert.equal(d.edges.filter(e => e.relation === 'ABOUT_CVE').length, 2)
  assert.match(d.nodes.find(n => n.key === `cve:${T}:CVE-2020-8203`)!.body, /CVSS 7\.4/)
  assert.match(d.nodes[0].body, /cve count: 3; kev count: 1; fix to: 4\.17\.21/)
})

test('a closed alert is not counted as open', () => {
  const d = extractEvent({ event_id: 'e', tenant_id: T, asset_id: 'x', event_type: 'new_device', severity: 'low', status: 'resolved', ip_address: '10.0.0.1', timestamp: '2026-01-01T00:00:00Z', details: {} })
  assert.equal(d.nodes[0].props.open, false)
})

test('final review: an alert on an asset with no IP does not print "(null)"', () => {
  const alert = { event_id: 'e', tenant_id: T, asset_id: 'x', event_type: 'new_device', severity: 'low', status: 'open', hostname: 'web-01', timestamp: '2026-01-01T00:00:00Z', details: {} }
  const body = extractEvent({ ...alert, ip_address: null }).nodes[0].body
  assert.ok(!body.includes('null'), body)
  assert.ok(!body.includes('()'), body)
  assert.match(body, /on web-01\. Raised/)
  assert.match(extractEvent({ ...alert, ip_address: '10.0.0.1' }).nodes[0].body, /on web-01 \(10\.0\.0\.1\)\. Raised/)
})

test('an advisory on an asset with no IP does not print "(null)"', () => {
  const adv = { advisory_id: 'abcdef1234', tenant_id: T, event_id: 'e1', asset_id: 'x', summary: 's', recommended_action: 'r', status: 'open', severity: 'high', event_type: 'cve_detected', hostname: 'web-01' }
  const body = extractAdvisory({ ...adv, ip_address: null }).nodes[0].body
  assert.ok(!body.includes('null'), body)
  assert.ok(!body.includes('()'), body)
  assert.match(body, /on web-01\. Summary/)
  assert.match(extractAdvisory({ ...adv, ip_address: '10.0.0.1' }).nodes[0].body, /on web-01 \(10\.0\.0\.1\)\. Summary/)
})

test('a secret pasted into an allowed field blocks the node', () => {
  const d = extractScan({ scan_id: 's', tenant_id: T, scan_type: 'active', status: 'failed', hosts_discovered: 0, started_at: '2026-01-01T00:00:00Z', failure_reason: 'connect postgresql://admin:hunter2@db/x failed' })
  const safe = safeDelta(d)
  assert.equal(safe.nodes.length, 0)
  assert.equal(safe.blocked, 1)
})

test('secret patterns catch literals, not references', () => {
  assert.ok(containsSecret('password = "correct-horse-battery"'))
  assert.ok(containsSecret('sk-abcdefghijklmnopqrstuvwxyz123456'))
  assert.ok(!containsSecret('apiKey = env.DEEPSEEK_API_KEY'))
  assert.ok(!containsSecret('Device web-01, IP 10.0.0.1'))
})

// ── Priority facts (docs/superpowers/specs/2027-01-02-knowledge-grows-with-data-design.md) ──
const ev = (over: Record<string, unknown> = {}) => ({
  event_id: 'e1', tenant_id: T, asset_id: 'x', event_type: 'cve_detected', severity: 'high', status: 'open', ip_address: '10.0.0.1',
  timestamp: '2026-12-01T00:00:00Z', details: {}, composite_risk_score: null, internet_facing: false, criticality_score: 5,
  clock_start: new Date('2026-12-01T00:00:00Z'), sla_policy: {}, ...over,
})
const adv = (over: Record<string, unknown> = {}) => ({
  advisory_id: 'abcdef1234', tenant_id: T, event_id: 'e1', asset_id: 'x', summary: 's', recommended_action: 'r', status: 'open', severity: 'high',
  event_type: 'cve_detected', hostname: 'h', ip_address: '10.0.0.1', details: {}, composite_risk_score: null, internet_facing: false, criticality_score: 5,
  clock_start: new Date('2026-12-01T00:00:00Z'), sla_policy: {}, ...over,
})

test('an alert node carries its priority, score, due date and reasons, as the Alerts page ranks it', () => {
  const n = extractEvent(ev({ event_type: 'cti_match', severity: 'critical', status: 'open', details: { match_kind: 'sighting' }, internet_facing: true, criticality_score: 9 })).nodes[0]!
  assert.deepEqual([n.props.priority, n.props.tier, n.props.due], ['P1', 'Compromise', '2026-12-02T00:00:00.000Z'])
  assert.equal(n.props.priorityScore, rankScore({ type: 'cti_match', severity: 'critical', details: { match_kind: 'sighting' }, compositeRiskScore: null, internetFacing: true, criticality: 9 }))
  assert.deepEqual(n.props.why, ['Threat intelligence matched on this device (P1 rule)', 'Device is internet-facing (+15)', 'Asset criticality 9/10'])
  assert.match(n.body, /Priority P1 \(Compromise\), score [\d.]+ of 100, due 2026-12-02T00:00:00.000Z\. Why: Threat intelligence matched/)
})

test('the tenant SLA policy sets the due date', () => {
  const n = extractEvent(ev({ event_type: 'exposure', severity: 'critical', status: 'open', sla_policy: { critical: 48 } })).nodes[0]!
  assert.equal(n.props.due, '2026-12-03T00:00:00.000Z')
})

test('bad SLA values and a missing criticality fall back to the defaults', () => {
  const n = extractEvent(ev({ event_type: 'exposure', severity: 'critical', status: 'open', sla_policy: { critical: 0, bogus: 5 }, criticality_score: null })).nodes[0]!
  assert.equal(n.props.due, new Date(Date.parse('2026-12-01T00:00:00Z') + SLA_DEFAULTS.critical * 3_600_000).toISOString())
  assert.equal(n.props.priorityScore, rankScore({ type: 'exposure', severity: 'critical', details: {}, compositeRiskScore: null, internetFacing: false, criticality: 5 }))
})

test('a closed alert keeps its priority but has no due date', () => {
  const n = extractEvent(ev({ status: 'resolved', details: { kev: true } })).nodes[0]!
  assert.deepEqual([n.props.priority, n.props.due], ['P2', null])
  assert.doesNotMatch(n.body, /due /)
})

test('an alert row without the priority columns still gets a priority, with no due date', () => {
  const n = extractEvent({ event_id: 'e', tenant_id: T, asset_id: 'x', event_type: 'exposure', severity: 'high', status: 'open', ip_address: '10.0.0.1', timestamp: '2026-01-01T00:00:00Z', details: {} }).nodes[0]!
  assert.deepEqual([n.props.priority, n.props.due], ['P3', null])
})

test('an alert node lists its CWE and ATT&CK technique ids', () => {
  const n = extractEvent(ev({ details: { cwe_ids: ['CWE-79', 'NVD-CWE-Other', 'x'], attack_techniques: ['T1190', 'T9999'] },
    indicators: [{ indicator_id: 'i', indicator_type: 'ip', value: '1.2.3.4', source: 'otx', attack_software: null, attack_techniques: ['T1071'] }] })).nodes[0]!
  assert.deepEqual(n.props.cwes, ['CWE-79'])
  assert.deepEqual([...(n.props.techniques as string[])].sort(), ['T1071', 'T1190'])
  assert.match(n.body, /Weaknesses: CWE-79\./)
  assert.match(n.body, /ATT&CK techniques: /)
})

test('an exposure alert lists the techniques of its exposure mapping', () => {
  const n = extractEvent(ev({ event_type: 'vulnerable_service', details: { cve_count: 2 }, internet_facing: true })).nodes[0]!
  assert.ok((n.props.techniques as string[]).includes('T1190'))
})

test('an advisory node carries its alert\'s priority; an inactive advisory has no due date', () => {
  const a = extractAdvisory(adv({ status: 'open', event_type: 'cve_detected', severity: 'high', details: { kev: true } })).nodes[0]!
  assert.deepEqual([a.props.priority, a.props.tier], ['P2', 'Exploited'])
  assert.ok(a.props.due)
  assert.match(a.body, /Priority P2 \(Exploited\)/)
  assert.equal(extractAdvisory(adv({ status: 'resolved', details: { kev: true } })).nodes[0]!.props.due, null)
})
