import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { planMerge, type MergeAddress, type MergeAsset } from './merge'
import { MERGE_UNDO_DAYS, reasonOk, survivorRevert, undoRefusal } from './mergeUndo'

const NOW = new Date('2026-12-01T00:00:00Z')
const asset = (id: string, extra: Partial<MergeAsset> = {}): MergeAsset => ({
  assetId: id, tenantId: 't', hostname: null, ipAddress: null, macAddress: null, hostKey: null, owner: null,
  deviceType: 'workstation', deviceTypeSource: 'auto', hardwareVendor: null, osInfo: {}, criticalityScore: 5,
  baselineState: null, isInternetFacing: false, source: 'scan_active', inMyAssets: true, lastScanned: null, createdAt: null,
  fieldOrigin: {}, serialNumber: null, ...extra,
})
const addr = (id: string, assetId: string, ip: string, mac: string | null, lastSeen: string, networkKey = '10.0.0.0/24'): MergeAddress =>
  ({ addressId: id, assetId, networkKey, ipAddress: ip, macAddress: mac, endedAt: null, lastSeen, firstSeen: lastSeen })
const ended = (ops: ReturnType<typeof planMerge>['ops']) => ops.flatMap((o) => (o.k === 'endAddressAt' || o.k === 'endAddress' ? [o.addressId] : []))

test('multi-NIC: each factory MAC keeps its current address; random MACs stay one card', () => {
  const s = asset('s'), l = asset('l')
  // a server with two cards on two networks, from two copies
  const twoCards = planMerge(s, [l], { relationships: [], topologyNodes: [], addresses: [
    addr('a1', 's', '10.0.0.5', '00:0d:3a:00:00:01', '2026-11-30T00:00:00Z'),
    addr('a2', 'l', '10.1.0.5', '00:0d:3a:00:00:02', '2026-11-29T00:00:00Z', '10.1.0.0/24'),
  ] }, NOW)
  assert.deepEqual(ended(twoCards.ops), [])
  // the same card on two networks: the device moved, the older address ends
  const moved = planMerge(s, [l], { relationships: [], topologyNodes: [], addresses: [
    addr('a1', 's', '10.0.0.5', '00:0d:3a:00:00:01', '2026-11-30T00:00:00Z'),
    addr('a2', 'l', '10.1.0.5', '00:0d:3a:00:00:01', '2026-11-29T00:00:00Z', '10.1.0.0/24'),
  ] }, NOW)
  assert.deepEqual(ended(moved.ops), ['a2'])
  // a phone's random MACs: one card, only the newest stays
  const phone = planMerge(s, [l], { relationships: [], topologyNodes: [], addresses: [
    addr('a1', 's', '10.0.0.5', '02:00:00:00:00:01', '2026-11-28T00:00:00Z'),
    addr('a2', 'l', '10.0.0.6', '06:00:00:00:00:02', '2026-11-30T00:00:00Z'),
  ] }, NOW)
  assert.deepEqual(ended(phone.ops), ['a1'])
})

test('every field is carried: the stricter personal data, a confirmed exposure, the newest network reading', () => {
  const s = asset('s', { personalData: 'personal', internetFacingOverride: null, networkLocation: { switch: 'sw1', seen_at: '2026-11-01T00:00:00Z' } })
  const l = asset('l', { personalData: 'sensitive', personalDataAt: '2026-11-20T00:00:00Z', internetFacingOverride: true,
    networkLocation: { switch: 'sw2', seen_at: '2026-11-25T00:00:00Z' }, portsSeenAt: '2026-11-29T00:00:00Z' })
  const f = planMerge(s, [l], { addresses: [], relationships: [], topologyNodes: [] }, NOW).mergedFields
  assert.equal(f.personalData, 'sensitive')
  assert.equal(f.personalDataAt, '2026-11-20T00:00:00Z')
  assert.equal(f.internetFacingOverride, true)
  assert.equal(f.isInternetFacing, true)
  assert.deepEqual(f.networkLocation, { switch: 'sw2', seen_at: '2026-11-25T00:00:00Z' })
  assert.deepEqual(f.portsSeenAt, new Date('2026-11-29T00:00:00Z'))
})

test('a field comes from the most trusted source: a person over the agent over a register over a scan', () => {
  const s = asset('s', { owner: 'IT', location: 'KL', hostname: 'DESKTOP-ABC', lifecycle: 'in_use',
    fieldOrigin: { owner: { from: 'integration', at: '' }, location: { from: 'spreadsheet', at: '' } } })
  const l = asset('l', { owner: 'Aina', location: null, hostname: 'fin-lt-07', lifecycle: 'retired', lifecycleAt: '2026-11-10T00:00:00Z',
    fieldOrigin: { owner: { from: 'manual', at: '' }, hostname: { from: 'agent', at: '' }, lifecycle: { from: 'manual', at: '' } } })
  const f = planMerge(s, [l], { addresses: [], relationships: [], topologyNodes: [] }, NOW).mergedFields
  assert.equal(f.owner, 'Aina')                 // a person's
  assert.equal(f.location, 'KL')                // only the survivor has one
  assert.equal(f.hostname, 'fin-lt-07')         // the agent's over a scan's
  assert.equal(f.lifecycle, 'retired')          // a person retired the copy
  assert.equal((f.fieldOrigin as Record<string, { from: string }>).owner!.from, 'manual')
  // a tie keeps the survivor's
  const tie = planMerge(asset('s', { owner: 'IT' }), [asset('l', { owner: 'Ops' })], { addresses: [], relationships: [], topologyNodes: [] }, NOW)
  assert.equal(tie.mergedFields.owner, 'IT')
})

test('cable links and breach entries follow the device', () => {
  const ops = planMerge(asset('s'), [asset('l')], { addresses: [], relationships: [], topologyNodes: [] }, NOW).ops.map((o) => o.k)
  assert.ok(ops.includes('moveNetworkLinks'))
  assert.ok(ops.includes('moveBreaches'))
  assert.ok(ops.indexOf('moveBreaches') < ops.indexOf('deleteAssets'))
})

test('undo sets back only the survivor fields the merge changed and nobody changed since', () => {
  const before = { asset_id: 's', owner: 'IT', hostname: 'a', ip_address: '10.0.0.5', updated_at: '1' }
  const after = { asset_id: 's', owner: 'Aina', hostname: 'b', ip_address: '10.0.0.6', updated_at: '2' }
  const now = { asset_id: 's', owner: 'Aina', hostname: 'b', ip_address: '10.0.0.9', updated_at: '3' }   // a scan moved the IP since
  assert.deepEqual(survivorRevert(before, after, now), { owner: 'IT', hostname: 'a' })
  // jsonb columns compare by value
  assert.deepEqual(survivorRevert({ os_info: { a: 1 } }, { os_info: { a: 1, b: 2 } }, { os_info: { a: 1, b: 2 } }), { os_info: { a: 1 } })
  // a key that is not a column name is never used
  assert.deepEqual(survivorRevert({ 'x"; drop': 1 }, { 'x"; drop': 2 }, { 'x"; drop': 2 }), {})
})

test('undo for 30 days, once; a merge without evidence needs a reason', () => {
  const at = new Date(NOW.getTime() - 10 * 86400_000)
  assert.equal(undoRefusal({ mergedAt: at, undoneAt: null, hasAfter: true }, NOW), null)
  assert.match(undoRefusal({ mergedAt: at, undoneAt: NOW, hasAfter: true }, NOW)!, /already undone/)
  assert.match(undoRefusal({ mergedAt: new Date(NOW.getTime() - (MERGE_UNDO_DAYS + 1) * 86400_000), undoneAt: null, hasAfter: true }, NOW)!, /30 days/)
  assert.equal(reasonOk('same laptop'), true)
  assert.equal(reasonOk('  same  '), false)
  assert.equal(reasonOk(undefined), false)
})

test('0056 only adds the merge journal', () => {
  const code = readFileSync(join(process.cwd(), 'drizzle/0056_asset_merges.sql'), 'utf8')
  assert.match(code, /CREATE TABLE IF NOT EXISTS "asset_merges"/)
  assert.match(code, /"survivor_id" uuid NOT NULL/)
  assert.doesNotMatch(code, /^\s*DELETE\b|\b(TRUNCATE|DROP TABLE|DROP COLUMN)\b/im)
})
