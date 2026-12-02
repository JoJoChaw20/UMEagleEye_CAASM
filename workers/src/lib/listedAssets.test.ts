import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { listedAsset, makesAsset, recordUpdate } from './listedAssets'
import { lifecycleOfStatus, registerKinds } from './integrations/registry'
import { matchAsset } from './identity'
import { findDuplicateGroups } from './duplicates'
import { addToIndex, emptyIndex, matchRecord } from './sourceMatch'
import { emptyRecord, type SourceRecord } from './integrations/types'

const now = new Date('2026-12-01T00:00:00Z')
const rec = (extra: Partial<SourceRecord>): SourceRecord => ({ ...emptyRecord('x'), ...extra })

test('a register record becomes a listed asset: no IP, its keys kept, fields marked as from the tool', () => {
  const p = listedAsset(rec({
    name: 'FIN-LT-07', serial: ' 5cg1234xyz ', manufacturer: 'HP', model: 'EliteBook 840 G8', owner: 'Aina',
    location: 'KL office', asset_tag: 'UM-0042', status: 'active', device_type: 'workstation',
    hardware_uuid: '11111111-2222-3333-4444-555555555555', macs: ['00-0D-3A-12-34-56', '02:00:00:aa:bb:cc'],
  }), 'snipeit', now)
  assert.equal('ipAddress' in p.values, false)
  assert.equal(p.values.serialNumber, '5CG1234XYZ')
  assert.equal(p.values.macAddress, '00:0d:3a:12:34:56')            // the private MAC is not kept
  assert.equal(p.values.lifecycle, 'in_use')
  assert.deepEqual(p.identifiers.map((i) => i.kind).sort(), ['hardware_uuid', 'mac', 'serial'])
  for (const f of ['hostname', 'owner', 'serial_number', 'model', 'asset_tag', 'location', 'lifecycle']) {
    assert.equal((p.values.fieldOrigin as Record<string, { from: string }>)[f]?.from, 'integration', f)
  }
})

test('retired or lost records make no asset; a cloud power state is not a lifecycle', () => {
  assert.equal(makesAsset(rec({ status: 'retired' })), false)
  assert.equal(makesAsset(rec({ status: 'lost' })), false)
  assert.equal(makesAsset(rec({ status: 'inactive' })), true)
  assert.equal(lifecycleOfStatus('snipeit', 'inactive'), 'in_stock')
  assert.equal(lifecycleOfStatus('azure', 'inactive'), null)          // a deallocated VM is not "in stock"
  assert.equal(listedAsset(rec({ status: 'inactive' }), 'azure', now).values.lifecycle, 'in_use')
  assert.deepEqual(registerKinds(), ['snipeit', 'spreadsheet'])
})

test('a matched record fills what the organisation knows, never over a person', () => {
  const asset = { owner: null, location: 'Penang', assetTag: null, serialNumber: 'ABC123', model: null, lifecycle: 'in_use',
    fieldOrigin: { location: { from: 'manual', at: '' }, serial_number: { from: 'agent', at: '' } } }
  const u = recordUpdate(rec({ owner: 'Aina', location: 'KL', asset_tag: 'UM-0042', serial: 'XYZ999', status: 'retired' }), 'snipeit', asset, now)
  assert.equal(u.set.owner, 'Aina')
  assert.equal('location' in u.set, false)       // a person set it
  assert.equal('serialNumber' in u.set, false)   // the agent's reading outranks a register's
  assert.equal(u.set.assetTag, 'UM-0042')
  assert.equal(u.set.lifecycle, 'retired')
  assert.ok(u.set.lifecycleAt)
})

test('rule 1-listed: a listed MAC joins only when no sensor knows the MAC, and only one asset is listed with it', () => {
  const input = { macClass: 'global' as const, mac: '00:0d:3a:12:34:56', ip: '10.0.0.5', hostKey: null, networkKey: '10.0.0.0/24' }
  const none = { macAddresses: [], hostKeyAssetIds: [], netIpAddresses: [] }
  assert.deepEqual(matchAsset(input, { ...none, listedMacAssetIds: ['listed'] }), { rule: '1-listed', assetId: 'listed', matchedAddressId: null })
  assert.equal(matchAsset(input, { ...none, listedMacAssetIds: ['a', 'b'] }).rule, 6)   // ambiguous: a new asset
  // a scanned device already holding the MAC wins over a register's claim
  const held = { addressId: 'ad1', assetId: 'scanned', networkKey: '10.0.0.0/24', ipAddress: '10.0.0.5', macAddress: input.mac, assetDeviceType: 'workstation' }
  assert.equal(matchAsset(input, { ...none, macAddresses: [held], listedMacAssetIds: ['listed'] }).assetId, 'scanned')
  assert.equal(matchAsset(input, { ...none, agentMacAssetIds: ['agent'], listedMacAssetIds: ['listed'] }).assetId, 'agent')
})

test('duplicate review names a listed MAC as the tool\'s, not the agent\'s', () => {
  const a = (id: string) => ({ assetId: id, hostname: null, ipAddress: null, macAddress: null, source: 'manual', inMyAssets: true, deviceType: 'workstation', lastScanned: null, createdAt: null })
  const groups = findDuplicateGroups([a('listed'), a('scanned')],
    [{ addressId: 'ad', assetId: 'scanned', networkKey: '10.0.0.0/24', ipAddress: '10.0.0.5', macAddress: '00:0d:3a:12:34:56', endedAt: null }],
    undefined, [{ assetId: 'listed', kind: 'mac', value: '00:0d:3a:12:34:56', source: 'integration' }])
  assert.equal(groups.length, 1)
  assert.equal(groups[0]!.confidence, 'safe')
  assert.deepEqual(groups[0]!.reasons, ['MAC 00:0d:3a:12:34:56 listed by a connected tool for this device'])
})

test('the asset tag matches a second list\'s row to the device the first list added, in any case', () => {
  const index = emptyIndex()
  addToIndex(index, 'asset_tag', 'UM-0007', 'srv')
  assert.deepEqual(matchRecord(rec({ asset_tag: ' um-0007 ', ips: ['192.168.1.10'] }), index), { assetId: 'srv', matchedBy: 'asset_tag' })
  // two assets with one tag: ambiguous, no match
  addToIndex(index, 'asset_tag', 'um-0007', 'other')
  assert.equal(matchRecord(rec({ asset_tag: 'UM-0007' }), index), null)
  // a different serial on the asset keeps a typo'd tag from joining another device
  const i2 = emptyIndex()
  addToIndex(i2, 'asset_tag', 'UM-0042', 'laptop')
  addToIndex(i2, 'serial', '5CG1234XYZ', 'laptop')
  assert.equal(matchRecord(rec({ asset_tag: 'UM-0042', serial: 'PF3ABC12' }), i2), null)
})

test('duplicate review flags two assets with one asset tag', () => {
  const a = (id: string) => ({ assetId: id, hostname: null, ipAddress: null, macAddress: null, source: 'manual', inMyAssets: true, deviceType: 'server', lastScanned: null, createdAt: null })
  const groups = findDuplicateGroups([a('x'), a('y')], [], undefined,
    [{ assetId: 'x', kind: 'asset_tag', value: 'UM-0007' }, { assetId: 'y', kind: 'asset_tag', value: 'um-0007' }])
  assert.equal(groups.length, 1)
  assert.equal(groups[0]!.confidence, 'safe')
  assert.deepEqual(groups[0]!.reasons, ['same asset tag UM-0007'])
})

test('0055 adds the switch, on for new connections and off for existing ones', () => {
  const sqlText = readFileSync(join(process.cwd(), 'drizzle/0055_integration_create_assets.sql'), 'utf8')
  const code = sqlText.split('\n').filter((l) => !l.trim().startsWith('--')).join('\n')
  assert.match(code, /ALTER TABLE "integrations" ADD COLUMN "create_assets" boolean DEFAULT true NOT NULL/)
  assert.match(code, /UPDATE "integrations" SET "create_assets" = false;/)
  assert.doesNotMatch(code, /^\s*DELETE\b|\bDROP\b/im)
})

test('a cloud record keeps its locally administered MACs as cloud_mac; a register record does not', () => {
  const r = rec({ macs: ['0a:1b:2c:3d:4e:5f', '00:0d:3a:12:34:56'] })
  assert.deepEqual(listedAsset(r, 'aws', now).identifiers.filter(i => i.kind === 'cloud_mac'), [{ kind: 'cloud_mac', value: '0a:1b:2c:3d:4e:5f' }])
  assert.deepEqual(listedAsset(rec({ macs: ['0a:1b:2c:3d:4e:5f'] }), 'snipeit', now).identifiers, [])
})
