import test from 'node:test'
import assert from 'node:assert/strict'
import { safeDelta, type Row } from './extract'
import { EVIDENCE_CHARS, EVIDENCE_MAX, capEvidence, extractBreach, extractIdentification } from './extractEvidence'
import { identify, type Evidence } from '../lib/identification'

const T = '11111111-1111-1111-1111-111111111111'

const breachRow = (): Row => ({
  breach_id: 'b1', tenant_id: T, asset_id: 'a1', event_id: 'e1', event_type: 'vulnerability',
  title: 'Laptop stolen', aware_at: '2026-12-01T00:00:00Z', harm_criteria: ['illegal_use'],
  sensitive: false, people_affected: 50, commissioner_notified_at: null, subjects_notified_at: null,
  notice_reason_recorded: false, hostname: 'ws-02',
})

test('extractBreach builds the node, due dates and edges', () => {
  const d = extractBreach(breachRow())
  assert.equal(d.nodes.length, 1)
  const n = d.nodes[0]!
  assert.equal(n.key, 'breach:b1')
  assert.equal(n.type, 'breach')
  assert.equal(n.roleGroup, 'analyst')
  assert.equal(n.visibility, 'company')
  assert.equal(n.sourceRef, 'breach_register:b1')
  assert.equal(n.title, 'Breach: Laptop stolen')
  assert.deepEqual(n.props.commissioner, { required: true, dueAt: '2026-12-04T00:00:00.000Z', notifiedAt: null })
  const subjects = n.props.subjects as Record<string, unknown>
  assert.equal(subjects.required, true)
  assert.equal(subjects.dueAt, null)
  assert.equal(n.props.keepUntil, '2028-12-01T00:00:00.000Z')
  assert.deepEqual(d.edges, [
    { from: 'breach:b1', to: 'asset:a1', relation: 'BREACH_ON', tenantId: T },
    { from: 'breach:b1', to: 'event:e1', relation: 'BREACH_FOR', tenantId: T },
  ])
  assert.match(n.body, /not yet notified/)
  const out = JSON.stringify(d)
  assert.doesNotMatch(out, /overdue/)
  assert.doesNotMatch(out, /"due"/)
})

test('extractBreach leaves out the narratives', () => {
  const out = JSON.stringify(extractBreach({
    ...breachRow(), root_cause: 'RC-SECRET-TEXT', chronology: 'CH-TEXT', no_notice_reason: 'NN-TEXT', commissioner_ref: 'REF-1',
    consequences: 'CQ-TEXT', containment: 'CT-TEXT', created_by: 'CB-USER',
  }))
  for (const v of ['RC-SECRET-TEXT', 'CH-TEXT', 'NN-TEXT', 'REF-1', 'CQ-TEXT', 'CT-TEXT', 'CB-USER']) assert.ok(!out.includes(v), v)
})

test('extractBreach with no tenant is empty', () => {
  assert.deepEqual(extractBreach({ breach_id: 'b1' }), { nodes: [], edges: [] })
  assert.deepEqual(extractBreach({ tenant_id: T }), { nodes: [], edges: [] })
})

test('extractBreach with no event_type adds no BREACH_FOR edge', () => {
  const d = extractBreach({ ...breachRow(), event_type: null })
  assert.deepEqual(d.edges.map(e => e.relation), ['BREACH_ON'])
})

test('extractBreach with a bad aware date does not throw and leaves the dates empty', () => {
  const n = extractBreach({ ...breachRow(), aware_at: 'not a date', occurred_at: 'nope', commissioner_notified_at: 'x' }).nodes[0]!
  assert.equal(n.props.keepUntil, null)
  assert.deepEqual(n.props.commissioner, { required: true, dueAt: null, notifiedAt: null })
})

const idRow = (): Row => ({
  asset_id: 'a1', tenant_id: T, hostname: 'hp-printer', mac_address: '3C:D9:2B:00:00:01', hardware_vendor: 'Hewlett Packard',
  device_type: 'iot', device_type_source: 'manual',
  device_type_hint: { model: 2, type: 'iot', label: 'Printer', rule: 'mac_vendor', confidence: 'medium', auto: false, evidence: 'HP MAC' },
})

test('extractIdentification builds the evidence node', () => {
  const r = idRow()
  const d = extractIdentification(r)
  const n = d.nodes[0]!
  assert.equal(n.key, 'identification:a1')
  assert.equal(n.type, 'identification')
  assert.equal(n.roleGroup, 'analyst')
  assert.equal(n.title, 'How hp-printer was identified')
  assert.deepEqual(d.edges, [{ from: 'identification:a1', to: 'asset:a1', relation: 'IDENTIFIES', tenantId: T }])
  assert.match(n.body, /set by hand/)
  assert.match(n.body, /Classifier hint: Printer, rule mac_vendor/)
  const idn = identify({
    hostname: r.hostname, mac: r.mac_address, macVendor: r.hardware_vendor, osInfo: r.os_info,
    deviceType: r.device_type, deviceTypeSource: r.device_type_source, inventory: r.id_inventory,
  })
  assert.equal((n.props.evidence as Evidence[]).length, Math.min(idn.evidence.length, 12))
  assert.equal((n.props.hint as Record<string, unknown>).rule, 'mac_vendor')
})

test('extractIdentification says who set the device type: agent, scan or hand', () => {
  const body = (src: string | null) => extractIdentification({ ...idRow(), device_type: 'server', device_type_source: src }).nodes[0]!.body
  assert.match(body('agent'), /Device type server, set by the device's own agent\./)
  assert.doesNotMatch(body('agent'), /by scans/)
  assert.match(body('manual'), /set by hand/)
  assert.match(body('auto'), /set automatically by scans/)
})

test('evidence is capped at 12 items of at most 160 characters', () => {
  assert.equal(EVIDENCE_MAX, 12)
  assert.equal(EVIDENCE_CHARS, 160)
  const list: Evidence[] = Array.from({ length: 30 }, (_, i) => ({
    field: 'type', value: `v${i}`.padEnd(150, 'x'), confidence: 'medium', source: `s${i}`.padEnd(150, 'y'), detail: 'd'.repeat(300),
  }))
  const out = capEvidence(list)
  assert.equal(out.length, 12)
  for (const e of out) {
    assert.ok(e.detail.length <= 163, String(e.detail.length))
    assert.ok(e.value.length <= 103 && e.source.length <= 103)
  }
})

test('a secret in identification evidence is blocked by safeDelta', () => {
  const r = idRow()
  r.device_type_hint = { ...r.device_type_hint, label: 'Printer AKIAABCDEFGHIJKLMNOP' }
  const safe = safeDelta(extractIdentification(r))
  assert.equal(safe.blocked, 1)
  assert.deepEqual(safe.nodes, [])
  assert.deepEqual(safe.edges, [])
})

test('extractIdentification never reads integration secrets or SNMP communities', () => {
  const out = JSON.stringify(extractIdentification({ ...idRow(), secret: 'SEC-VALUE', settings: { k: 'SET-VALUE' }, snmp_communities: ['COMM-VALUE'] }))
  for (const v of ['SEC-VALUE', 'SET-VALUE', 'COMM-VALUE']) assert.ok(!out.includes(v), v)
})

test('extractIdentification with no tenant is empty', () => {
  assert.deepEqual(extractIdentification({ ...idRow(), tenant_id: null }), { nodes: [], edges: [] })
})

// ── fix round 1 ──

test('a notice that is not required has no due date', () => {
  const none = extractBreach({ ...breachRow(), harm_criteria: [], people_affected: 5 }).nodes[0]!
  assert.deepEqual(none.props.commissioner, { required: false, dueAt: null, notifiedAt: null })
  assert.deepEqual(none.props.subjects, { required: false, dueAt: null, notifiedAt: null })
  assert.doesNotMatch(none.body, /due by/)
  assert.match(none.body, /Notice to the Commissioner: not required\./)
  // scale alone: the Commissioner is notified, the people affected need not be told
  const scale = extractBreach({ ...breachRow(), harm_criteria: [], people_affected: 5000, commissioner_notified_at: '2026-12-02T00:00:00Z' }).nodes[0]!
  assert.equal((scale.props.commissioner as Record<string, unknown>).dueAt, '2026-12-04T00:00:00.000Z')
  assert.deepEqual(scale.props.subjects, { required: false, dueAt: null, notifiedAt: null })
})

test('a secret cut by identify at 120 characters still drops the node', () => {
  const r = { ...idRow(), device_type_hint: null, os_info: { os_hint: `${'L'.repeat(110)} AKIAABCDEFGHIJKLMNOP` } }
  const d = extractIdentification(r)
  assert.deepEqual(safeDelta(d).nodes, [])
  assert.deepEqual(safeDelta(d).edges, [])
  assert.ok(!JSON.stringify(d).includes('AKIAABCD'))
})

test('a secret straddling the 160-character evidence cut drops the node', () => {
  const r = { ...idRow(), device_type_hint: null, os_info: { ai_identification: { by: 'm', model: 'X1', reason: `${'r'.repeat(150)} AKIAABCDEFGHIJKLMNOP` } } }
  const d = extractIdentification(r)
  assert.deepEqual(safeDelta(d).nodes, [])
  assert.ok(!JSON.stringify(d).includes('AKIAABCD'))
})

test('a secret in a nested identify input drops the node', () => {
  const inputs: Row[] = [
    { os_info: { services: [{ port: 443, facts: { tls: { subject_cn: 'password=Hunter2Secret99' } } }] } },
    { os_info: { upnp: { manufacturer: 'x', model_name: `${'m'.repeat(110)} AKIAABCDEFGHIJKLMNOP` } } },
    { id_inventory: { hardware: { manufacturer: 'ghp_abcdefghijklmnopqrstuvwxyz0123456789' } } },
    { hostname: 'AKIAABCDEFGHIJKLMNOP' },
  ]
  for (const extra of inputs) assert.deepEqual(safeDelta(extractIdentification({ ...idRow(), ...extra })).nodes, [], JSON.stringify(extra))
})

test('an odd hint writes no hint sentence', () => {
  for (const h of [{}, { label: { a: 1 }, rule: 5 }, { label: '', rule: 'x' }]) {
    const n = extractIdentification({ ...idRow(), device_type_hint: h }).nodes[0]!
    assert.doesNotMatch(n.body, /Classifier hint/)
    assert.doesNotMatch(n.body, /object Object/)
    assert.equal(n.props.hint, null)
  }
})
