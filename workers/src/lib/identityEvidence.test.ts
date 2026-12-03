import { test } from 'node:test'
import assert from 'node:assert/strict'
import { EVIDENCE, identityConflict, mayJoin, mayOverride, normalizeSerial } from './identityEvidence'
import { bindMachine, type BindingCandidate } from './endpointInventory'
import { findDuplicateGroups, type DupAddress, type DupAsset, type DupIdentifier } from './duplicates'
import { addToIndex, emptyIndex, matchRecord } from './sourceMatch'
import { emptyRecord } from './integrations/types'
import { sanitizeHostKey } from './identity'
import { isGenericHostname } from './hostnames'
import { normalizeHardwareUuid } from './machineIdentity'

const H1 = '11111111-2222-3333-4444-555555555551'
const H2 = '11111111-2222-3333-4444-555555555552'

test('conflicts: different strong keys of one kind prove two devices; unknown proves nothing', () => {
  assert.equal(identityConflict({ hardwareUuids: [H1] }, { hardwareUuids: [H2] }), 'hardware_uuid')
  assert.equal(identityConflict({ serials: ['PF3ABC12'] }, { serials: ['pf3abc99'] }), 'serial')
  assert.equal(identityConflict({ serials: ['PF3ABC12'] }, { serials: [' pf3abc12 '] }), null)   // cleaned alike
  assert.equal(identityConflict({ osInstallIds: ['a'.repeat(32)] }, { osInstallIds: ['b'.repeat(31) + 'c'] }), 'os_install_id')
  assert.equal(identityConflict({ hardwareUuids: [H1] }, {}), null)
  assert.equal(identityConflict({}, {}), null)
})

test('what may still join conflicting devices', () => {
  assert.equal(mayOverride('hardware_uuid', 'strong'), false)   // a cloned VM: nothing
  assert.equal(mayOverride('serial', 'strong'), true)
  assert.equal(mayOverride('serial', 'medium'), false)          // a dock's MAC moves between laptops
  assert.equal(mayOverride('os_install_id', 'medium'), true)    // a reinstall keeps the cards
  assert.equal(mayOverride('os_install_id', 'weak'), false)     // two phones of one model share a name
  assert.equal(mayJoin({}, {}, 'weak'), true)
})

test('serial placeholders and too-long values never identify a device', () => {
  assert.equal(normalizeSerial('To be filled by O.E.M.'), null)
  assert.equal(normalizeSerial('x'.repeat(65)), null)
  assert.equal(normalizeSerial('  5cg1234xyz '), '5CG1234XYZ')
})

test('one list of default names: the host key and duplicate review agree', () => {
  for (const name of ['Android', 'android-2', 'android-83f59958ba7e18a1', 'Android_8F3A2C1D', 'iPhone', 'iPad-2', 'MacBook-Pro', 'localhost.localdomain']) {
    assert.equal(isGenericHostname(name), true, name)
    assert.equal(sanitizeHostKey(name), null, name)
  }
  for (const name of ['FINANCE-PC-01', 'OPPO-A31', 'jo-laptop']) {
    assert.equal(isGenericHostname(name), false, name)
    assert.equal(sanitizeHostKey(name), name.toLowerCase(), name)
  }
})

// ── The golden table ────────────────────────────────────────────
// Each row is two devices: A (an agent reporting now, or a register record) and B (an asset already in
// the inventory). Agent binding, integration matching and duplicate review must give the expected
// answer, and must never contradict each other: what binding joins, duplicate review flags; what
// duplicate review calls a safe merge, binding joins.
interface Dev { hw?: string; serial?: string; os?: string; mac?: string; name?: string }
interface Row { name: string; a: Dev; b: Dev; bind: boolean; dup: 'safe' | 'review' | null; record?: boolean }

const OS1 = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
const OS2 = '0f9e8d7c6b5a49382716f5e4d3c2b1a0'
const M1 = '00:0d:3a:12:34:56'
const M2 = '00:0d:3a:12:34:57'

const ROWS: Row[] = [
  { name: 'same hardware UUID', a: { hw: H1, mac: M1 }, b: { hw: H1, mac: M2 }, bind: true, dup: 'safe', record: true },
  { name: 'same serial (a register laptop, then its agent)', a: { serial: '5CG1234XYZ' }, b: { serial: '5cg1234xyz' }, bind: true, dup: 'safe', record: true },
  { name: 'same serial, different hardware (cloned VM)', a: { hw: H1, serial: 'VMW-1234' }, b: { hw: H2, serial: 'VMW-1234' }, bind: false, dup: 'review', record: false },
  { name: 'same MAC, different serials (a USB dock moved)', a: { serial: '5CG1234XYZ', mac: M1 }, b: { serial: '5CG9999AAA', mac: M1 }, bind: false, dup: 'review', record: false },
  { name: 'same MAC, different OS installation (reinstalled)', a: { os: OS1, mac: M1 }, b: { os: OS2, mac: M1 }, bind: true, dup: 'safe', record: true },
  { name: 'same OS installation, different hardware (cloned VM)', a: { hw: H1, os: OS1 }, b: { hw: H2, os: OS1 }, bind: false, dup: 'review' },
  { name: 'same phone name, different install (two phones of one model)', a: { os: OS1, name: 'Samsung SM-A546E' }, b: { os: OS2, name: 'Samsung SM-A546E' }, bind: false, dup: 'review' },
  { name: 'same placeholder serial only', a: { serial: 'To be filled by O.E.M.' }, b: { serial: 'To be filled by O.E.M.' }, bind: false, dup: null, record: false },
  { name: 'nothing in common', a: { hw: H1, mac: M1 }, b: { hw: H2, mac: M2 }, bind: false, dup: null, record: false },
]

function bindingOf(r: Row): boolean {
  const hwA = normalizeHardwareUuid(r.a.hw) ?? null
  const hwB = normalizeHardwareUuid(r.b.hw)
  const sA = normalizeSerial(r.a.serial), sB = normalizeSerial(r.b.serial)
  const b: BindingCandidate = {
    assetId: 'B', inMyAssets: false, lastScanned: null, hasMac: !!r.b.mac,
    hardwareUuids: hwB ? [hwB] : [], serials: sB ? [sB] : [], osInstallIds: r.b.os ? [r.b.os] : [],
  }
  const key = (x?: string | null, y?: string | null) => !!x && x === y
  const hostA = sanitizeHostKey(r.a.name), hostB = sanitizeHostKey(r.b.name)
  const d = bindMachine({
    boundAssetId: null, hardwareUuid: hwA, serial: sA, osInstallId: r.a.os ?? null,
    hardwareUuidMatches: key(hwA, hwB) ? [b] : [],
    serialMatches: key(sA, sB) ? [b] : [],
    osInstallIdMatches: key(r.a.os, r.b.os) ? [b] : [],
    macMatches: key(r.a.mac, r.b.mac) ? [b] : [],
    hostKeyMatches: key(hostA, hostB) ? [b] : [],
    ipMatches: [],
  }).decision
  return d?.assetId === 'B'
}

function duplicateOf(r: Row): 'safe' | 'review' | null {
  const asset = (id: string, d: Dev): DupAsset => ({
    assetId: id, hostname: d.name ?? null, ipAddress: id === 'A' ? '10.0.0.1' : '10.0.0.2', macAddress: d.mac ?? null,
    source: 'agent', inMyAssets: true, deviceType: 'workstation', lastScanned: null, createdAt: null,
  })
  const addresses: DupAddress[] = [r.a, r.b].map((d, i) => ({
    addressId: `ad${i}`, assetId: i ? 'B' : 'A', networkKey: '10.0.0.0/24', ipAddress: `10.0.0.${i + 1}`, macAddress: d.mac ?? null, endedAt: null,
  }))
  const ids: DupIdentifier[] = []
  for (const [id, d] of [['A', r.a], ['B', r.b]] as const) {
    if (d.hw) ids.push({ assetId: id, kind: 'hardware_uuid', value: d.hw })
    if (d.serial) ids.push({ assetId: id, kind: 'serial', value: d.serial })
    if (d.os) ids.push({ assetId: id, kind: 'os_install_id', value: d.os })
  }
  const groups = findDuplicateGroups([asset('A', r.a), asset('B', r.b)], addresses, undefined, ids)
  return groups[0]?.confidence ?? null
}

function recordOf(r: Row): boolean {
  const index = emptyIndex()
  if (r.b.hw) addToIndex(index, 'hardware_uuid', r.b.hw, 'B')
  if (r.b.serial) addToIndex(index, 'serial', r.b.serial, 'B')
  if (r.b.mac) addToIndex(index, 'mac', r.b.mac, 'B')
  const m = matchRecord({ ...emptyRecord('x'), hardware_uuid: r.a.hw ?? null, serial: r.a.serial ?? null, macs: r.a.mac ? [r.a.mac] : [] }, index)
  return m?.assetId === 'B'
}

for (const r of ROWS) {
  test(`golden: ${r.name}`, () => {
    const bind = bindingOf(r)
    const dup = duplicateOf(r)
    assert.equal(bind, r.bind, 'agent binding')
    assert.equal(dup, r.dup, 'duplicate review')
    if (r.record !== undefined) assert.equal(recordOf(r), r.record, 'integration matching')
    // never contradict each other
    if (bind) assert.notEqual(dup, null, 'binding joined what duplicate review does not flag')
    if (dup === 'safe') assert.equal(bind, true, 'duplicate review calls a safe merge what binding keeps apart')
  })
}

test('golden: cloud_mac is medium evidence', () => {
  assert.equal(EVIDENCE.cloud_mac.strength, 'medium')
})
