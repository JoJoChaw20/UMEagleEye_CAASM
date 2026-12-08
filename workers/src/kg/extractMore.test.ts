import test from 'node:test'
import assert from 'node:assert/strict'
import { safeDelta, type GraphDelta, type Row } from './extract'
import { extractDrift, extractSensors, withAssetExtras } from './extractMore'

const T = '11111111-1111-1111-1111-111111111111'
const assetDelta = (r: Row): GraphDelta => ({
  nodes: [{ key: `asset:${r.asset_id}`, tenantId: T, visibility: 'company', roleGroup: 'analyst', type: 'asset', title: 'h', body: 'Device h.', props: { a: 1 } }],
  edges: [],
})

test('withAssetExtras adds seen-by and identification to an asset', () => {
  const d = withAssetExtras(assetDelta)({
    asset_id: 'a1', tenant_id: T, hostname: 'hp-printer', mac_address: '3C:D9:2B:00:00:01', hardware_vendor: 'Hewlett Packard',
    device_type: 'iot', device_type_source: 'manual',
    seen_by: [{ kind: 'azure', ref: 'Azure VMs', last_seen: '2026-12-01T00:00:00Z' }, { kind: 'agent', ref: 'ag1', last_seen: '2026-12-02T00:00:00Z' }],
  })
  const n = d.nodes[0]
  assert.deepEqual(n.props.seenBy, [
    { kind: 'azure', ref: 'Azure VMs', lastSeen: '2026-12-01T00:00:00.000Z' },
    { kind: 'agent', ref: 'ag1', lastSeen: '2026-12-02T00:00:00.000Z' },
  ])
  assert.match(n.body, /Seen by: Azure VMs \(Azure\), agent\./)
  const id = n.props.identified as Record<string, unknown>
  assert.deepEqual(Object.keys(id).sort(), ['confidence', 'model', 'os', 'type', 'vendor'])
  assert.equal(id.type, 'iot')
  assert.equal(n.props.a, 1)
})

test('withAssetExtras leaves a non-asset delta unchanged', () => {
  const base = (): GraphDelta => ({ nodes: [{ key: 'agent:x', tenantId: T, visibility: 'company', roleGroup: 'analyst', type: 'agent', title: 't', body: 'b', props: {} }], edges: [] })
  assert.deepEqual(withAssetExtras(base)({ seen_by: [{ kind: 'agent' }] }), base())
})

test('withAssetExtras with no seen_by adds no seen-by sentence', () => {
  const n = withAssetExtras(assetDelta)({ asset_id: 'a1', tenant_id: T, hostname: 'h', seen_by: null }).nodes[0]
  assert.ok(!n.body.includes('Seen by'))
  assert.deepEqual(n.props.seenBy, [])
})

const drift = { drift_id: 'd1', tenant_id: T, asset_id: 'a1', hostname: 'web-01', ip_address: '10.0.0.1', field: 'os', from_value: 'Win10', to_value: 'Win11', source: 'agent', outcome: 'accepted', detected_at: '2026-12-05T10:00:00Z' }

test('extractDrift builds the node and DRIFT_OF edge', () => {
  const d = extractDrift(drift)
  assert.equal(d.nodes.length, 1)
  const n = d.nodes[0]
  assert.equal(n.key, 'drift:d1')
  assert.equal(n.type, 'drift')
  assert.equal(n.tenantId, T)
  assert.equal(n.title, 'web-01 os changed')
  assert.match(n.body, /Win10/)
  assert.match(n.body, /Win11/)
  assert.match(n.body, /2026-12-05T10:00:00\.000Z/)
  assert.deepEqual(n.props, { field: 'os', from: 'Win10', to: 'Win11', source: 'agent', outcome: 'accepted', at: '2026-12-05T10:00:00.000Z', assetKey: 'asset:a1' })
  assert.deepEqual(d.edges, [{ from: 'drift:d1', to: 'asset:a1', relation: 'DRIFT_OF', tenantId: T }])
})

test('extractDrift with no tenant is empty', () => {
  assert.deepEqual(extractDrift({ ...drift, tenant_id: null }), { nodes: [], edges: [] })
})

test('extractSensors one node per tenant with SENSOR_AGENT edges', () => {
  const d = extractSensors({ tenant_id: T, sensors: [
    { network: '10.0.0.0/24', agent_id: 'g1', agent_name: 'Sensor A', manual: false },
    { network: '10.0.1.0/24', agent_id: 'g2', agent_name: 'Sensor B', manual: true },
  ] })
  assert.equal(d.nodes.length, 1)
  assert.equal(d.nodes[0].key, `sensors:${T}`)
  assert.equal(d.nodes[0].type, 'sensor')
  assert.equal(d.nodes[0].title, 'Discovery sensors')
  assert.equal(d.nodes[0].body.split('\n').length, 2)
  assert.match(d.nodes[0].body, /10\.0\.1\.0\/24/)
  assert.deepEqual(d.edges.map(e => [e.to, e.relation]), [['agent:g1', 'SENSOR_AGENT'], ['agent:g2', 'SENSOR_AGENT']])
})

test('extractSensors with no sensors is empty', () => {
  assert.deepEqual(extractSensors({ tenant_id: T, sensors: [] }), { nodes: [], edges: [] })
})

test('a secret in a drift value is blocked by safeDelta', () => {
  const s = safeDelta(extractDrift({ ...drift, to_value: 'AKIAABCDEFGHIJKLMNOP' }))
  assert.equal(s.blocked, 1)
  assert.deepEqual(s.nodes, [])
})
