import { test } from 'node:test'
import assert from 'node:assert/strict'
import { bindMachine, type BindingCandidate, type BindingInput } from './endpointInventory'

const NONE: BindingInput = { boundAssetId: null, macMatches: [], hostKeyMatches: [], ipMatches: [] }
const cand = (assetId: string, over: Partial<BindingCandidate> = {}): BindingCandidate =>
  ({ assetId, inMyAssets: false, lastScanned: null, hasMac: false, ...over })

const PHONE_A = 'a1b2c3'     // hash of ANDROID_ID: the phone agent's only strong key
const PHONE_B = 'd4e5f6'

test('a second phone of the same model is not written into the first phone\'s asset', () => {
  // both default to the name "Samsung SM-A546E", so the hostname rule finds the first phone
  const first = cand('phone-a', { osInstallIds: [PHONE_A] })
  assert.equal(bindMachine({ ...NONE, osInstallId: PHONE_B, hostKeyMatches: [first] }).decision, null)
  assert.equal(bindMachine({ ...NONE, osInstallId: PHONE_B, ipMatches: [first] }).decision, null)
})

test('the same phone still binds by its name when its id matches or was never recorded', () => {
  assert.deepEqual(bindMachine({ ...NONE, osInstallId: PHONE_A, hostKeyMatches: [cand('phone-a', { osInstallIds: [PHONE_A] })] }).decision,
    { assetId: 'phone-a', matchedBy: 'hostname' })
  // an asset found by a scan has no recorded install id: the name may bind it
  assert.deepEqual(bindMachine({ ...NONE, osInstallId: PHONE_A, hostKeyMatches: [cand('scanned')] }).decision,
    { assetId: 'scanned', matchedBy: 'hostname' })
})

test('of two same-named assets, the one with this install id is chosen', () => {
  const r = bindMachine({ ...NONE, osInstallId: PHONE_A,
    hostKeyMatches: [cand('phone-b', { osInstallIds: [PHONE_B] }), cand('phone-a', { osInstallIds: [PHONE_A] })] })
  assert.deepEqual(r.decision, { assetId: 'phone-a', matchedBy: 'hostname' })
})

test('a reinstalled OS on the same computer still binds by its MAC', () => {
  const r = bindMachine({ ...NONE, osInstallId: 'new-guid', macMatches: [cand('pc', { osInstallIds: ['old-guid'], hasMac: true })] })
  assert.deepEqual(r.decision, { assetId: 'pc', matchedBy: 'mac' })
})

test('an agent joins the one asset a cloud connector listed with its cloud MAC; several assets mean no join', () => {
  assert.deepEqual(bindMachine({ ...NONE, cloudMacMatches: [cand('listed')] }).decision, { assetId: 'listed', matchedBy: 'cloud_mac' })
  assert.equal(bindMachine({ ...NONE, cloudMacMatches: [cand('a'), cand('b')] }).decision, null)
  // no cloudMacMatches (the route finds none, e.g. only agent-sourced cloud_mac rows): a new asset
  assert.equal(bindMachine({ ...NONE }).decision, null)
  // a different hardware UUID still keeps them apart
  assert.equal(bindMachine({ ...NONE, hardwareUuid: 'aaaaaaaa-0000-0000-0000-000000000001',
    cloudMacMatches: [cand('listed', { hardwareUuids: ['bbbbbbbb-0000-0000-0000-000000000002'] })] }).decision, null)
})

// ── extraCardAddresses: a computer on two subnets is a device on both ──
import { extraCardAddresses, type InventoryPayload } from './endpointInventory'

const labVm = (interfaces: InventoryPayload['network']['interfaces'], primary = '192.168.36.50'): InventoryPayload => ({
  schema: 1, platform: 'linux', collected_at: '2026-12-28T00:00:00Z', identity: { hostname: 'lab-ubuntu' },
  network: { primary_ip: primary, interfaces }, software: [],
})
const key24 = (ip: string) => ip.split('.').slice(0, 3).join('.') + '.0/24'

test('extraCardAddresses: each further physical card gives an address on its own network, with its MAC', () => {
  const inv = labVm([
    { name: 'ens33', mac: '00:0c:29:04:6c:77', physical: true, ipv4: ['192.168.36.50', '10.99.0.10'] },
    { name: 'ens37', mac: '00:0c:29:04:6c:81', physical: true, ipv4: ['192.168.217.135'] },
  ])
  assert.deepEqual(extraCardAddresses(inv, key24('192.168.36.50'), key24), [
    { ip: '10.99.0.10', mac: '00:0c:29:04:6c:77', networkKey: '10.99.0.0/24' },
    { ip: '192.168.217.135', mac: '00:0c:29:04:6c:81', networkKey: '192.168.217.0/24' },
  ])
})

test('extraCardAddresses: skips the primary network, a second IP on one network, virtual cards and link-local', () => {
  const inv = labVm([
    { name: 'eth0', mac: '00:0c:29:00:00:01', physical: true, ipv4: ['192.168.36.50', '192.168.36.51'] },
    { name: 'eth1', mac: '00:0c:29:00:00:02', physical: true, ipv4: ['192.168.217.135', '192.168.217.136', '169.254.1.2'] },
    { name: 'VMnet1', mac: '00:50:56:c0:00:01', physical: false, virtual: true, ipv4: ['10.99.0.20'] },
  ])
  assert.deepEqual(extraCardAddresses(inv, key24('192.168.36.50'), key24).map(a => a.ip), ['192.168.217.135'])
})

test('extraCardAddresses: one card, or no network key, gives nothing', () => {
  const one = labVm([{ name: 'eth0', mac: '00:0c:29:00:00:01', physical: true, ipv4: ['192.168.36.50'] }])
  assert.deepEqual(extraCardAddresses(one, key24('192.168.36.50'), key24), [])
  const two = labVm([{ name: 'eth0', mac: '00:0c:29:00:00:01', physical: true, ipv4: ['192.168.36.50', '10.99.0.10'] }])
  assert.deepEqual(extraCardAddresses(two, key24('192.168.36.50'), () => null), [])
})
