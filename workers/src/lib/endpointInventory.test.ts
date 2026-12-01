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
