import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mayWrite, originPatch, trustedUpdate } from './fieldTrust'
import { dedupeSightings, isSourceKind, scanSourceKind, SENSOR_KINDS } from './assetSources'
import { inServiceValue, isLifecycle } from './assetLifecycle'

const at = new Date('2026-12-01T00:00:00Z')

test('a person always wins and is never overwritten by a sensor or a tool', () => {
  const origin = { serial_number: { from: 'manual', at: at.toISOString() } }
  assert.equal(mayWrite('serial_number', 'agent', origin), false)
  assert.equal(mayWrite('serial_number', 'integration', origin), false)
  assert.equal(mayWrite('serial_number', 'manual', origin), true)
})

test('the machine knows itself best; the organisation knows the rest', () => {
  // serial: the agent's reading beats a register's
  assert.equal(mayWrite('serial_number', 'agent', { serial_number: { from: 'integration', at: '' } }), true)
  assert.equal(mayWrite('serial_number', 'integration', { serial_number: { from: 'agent', at: '' } }), false)
  // location: the register beats a spreadsheet, a spreadsheet beats nothing better
  assert.equal(mayWrite('location', 'integration', { location: { from: 'spreadsheet', at: '' } }), true)
  assert.equal(mayWrite('location', 'spreadsheet', { location: { from: 'integration', at: '' } }), false)
  assert.equal(mayWrite('owner', 'agent', {}), true)   // nobody set it yet
})

test('trustedUpdate: empty values never clear, unchanged values keep their origin, outranked sources are skipped', () => {
  const r = trustedUpdate({ serial_number: 'ABC123', model: null }, { serial_number: { from: 'agent', at: '' } },
    { serial_number: 'ABC123', model: '' }, 'agent', at)
  assert.deepEqual(r.set, {})
  assert.deepEqual(r.origin, {})
  const s = trustedUpdate({ model: null }, { model: { from: 'manual', at: '' } }, { model: 'EliteBook' }, 'agent', at)
  assert.deepEqual(s.set, {})
  const u = trustedUpdate({ model: 'Old' }, {}, { model: 'EliteBook 840' }, 'agent', at)
  assert.deepEqual(u.set, { model: 'EliteBook 840' })
  assert.deepEqual(u.origin, originPatch(['model'], 'agent', at))
})

test('Seen by: kinds, scan uploads, one row per source', () => {
  assert.equal(scanSourceKind('active'), 'active_scan')
  assert.equal(scanSourceKind('passive'), 'passive')
  assert.equal(scanSourceKind('snmp'), 'network_agent')
  assert.equal(isSourceKind('spreadsheet'), true)
  assert.equal(isSourceKind('scan_active'), false)          // the old single-source value is not a kind
  assert.equal(SENSOR_KINDS.includes('integration'), false) // a tool listing a device is not a sighting
  const a = new Date('2026-12-01T01:00:00Z'), b = new Date('2026-12-01T02:00:00Z')
  const rows = dedupeSightings([
    { assetId: 'x', tenantId: 't', kind: 'passive', at: a },
    { assetId: 'x', tenantId: 't', kind: 'passive', at: b },
    { assetId: 'x', tenantId: 't', kind: 'passive', ref: 'agent-2', at: a },
  ])
  assert.equal(rows.length, 2)
  assert.equal(rows.find((r) => r.ref === '')!.at, b)
})

test('lifecycle: retired, lost and disposed are out of service', () => {
  for (const v of ['in_use', 'in_stock', 'in_repair', null, undefined]) assert.equal(inServiceValue(v), true, String(v))
  for (const v of ['retired', 'lost', 'disposed']) assert.equal(inServiceValue(v), false, v)
  assert.equal(isLifecycle('retired'), true)
  assert.equal(isLifecycle('archived'), false)
})
